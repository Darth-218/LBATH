"""Input boundary of the evaluator: the run bundle.

The evaluator never talks to a live hunter, a live model, or a live evidence
store. It reads one frozen JSON bundle per run plus hidden ground truth, and
writes one scorecard. That is what makes #12 buildable before #10 (evidence
store) and #11 (retrieval interface) exist: the bundle *is* the interface, and
those items only have to produce it.

See `evaluation/README.md` for why the ground truth is not in the bundle.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .contract import BUNDLE_SCHEMA_PATH, MIN_ROLLOUTS


class BundleError(ValueError):
    """The run bundle or ground truth is unusable; the run cannot be scored."""


@dataclass(frozen=True)
class EvidenceRecord:
    record_id: str
    event_id: str
    host: str | None
    timestamp: datetime | None
    sha256: str


@dataclass(frozen=True)
class EvidenceSnapshot:
    """Frozen copy of what the hunter could see, keyed both ways."""

    records: dict[str, EvidenceRecord]
    by_event: dict[str, EvidenceRecord]

    def by_event_metadata(self) -> dict[str, tuple[str | None, datetime | None]]:
        return {
            event_id: (record.host, record.timestamp)
            for event_id, record in self.by_event.items()
        }


@dataclass(frozen=True)
class Finding:
    finding_id: str
    evidence: tuple[str, ...]
    sufficient: bool


@dataclass(frozen=True)
class Flag:
    record_id: str
    tactic: str | None
    confidence: float | None


@dataclass(frozen=True)
class Action:
    action_id: str
    target_event_id: str


@dataclass(frozen=True)
class Cost:
    usd: float
    tokens_in: int
    tokens_out: int
    tool_calls: int
    agent_turns: int
    wall_clock_s: float


@dataclass(frozen=True)
class RetrievalQuery:
    query: str
    result_ids: tuple[str, ...]


@dataclass(frozen=True)
class Retrieval:
    queries: int
    trace: tuple[RetrievalQuery, ...]


@dataclass(frozen=True)
class Rollout:
    seed: int
    flags: tuple[Flag, ...]
    findings: tuple[Finding, ...]
    actions: tuple[Action, ...]
    cost: Cost
    retrieval: Retrieval
    first_hit_latency_s: float | None


@dataclass(frozen=True)
class Episode:
    episode_id: str
    rollouts: tuple[Rollout, ...]


@dataclass(frozen=True)
class DatasetRef:
    name: str
    version: str
    manifest_sha256: str
    holdout_split_id: str
    tolerance_s: int


@dataclass(frozen=True)
class HunterRef:
    name: str
    config_sha256: str
    provider: str
    model_name: str
    model_version: str
    temperature: float


@dataclass(frozen=True)
class RolloutConfig:
    k: int
    seeds: tuple[int, ...]
    bootstrap_seed: int


@dataclass(frozen=True)
class Budget:
    max_tool_calls: int
    review_budget: int


@dataclass(frozen=True)
class LeakageAttestation:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class RunBundle:
    experiment_id: str
    suite: str
    actions_scored: bool
    dataset: DatasetRef
    hunter: HunterRef
    rollouts: RolloutConfig
    budget: Budget
    cost_matrix: dict[str, float] | None
    evidence: EvidenceSnapshot
    episodes: tuple[Episode, ...]
    leakage: tuple[LeakageAttestation, ...]

    def episode(self, episode_id: str) -> Episode:
        for episode in self.episodes:
            if episode.episode_id == episode_id:
                return episode
        raise BundleError(f"no episode {episode_id!r} in bundle")


def _parse_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BundleError(f"invalid timestamp {value!r}: {exc}") from exc


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BundleError(message)


def _merge_event_metadata(
    by_event: dict[str, EvidenceRecord], record: EvidenceRecord
) -> None:
    """Keep one canonical host/timestamp per event, independent of order.

    Several records can describe one event (raw, normalized, summary), and some
    of them legitimately carry no host or no timestamp. Taking whichever record
    happened to be read first made credit depend on bundle ordering: a null
    record in front of a good one moved a rollout from 0.50 to 0.25. The
    canonical record is the first non-null value for each field, and two records
    that disagree on a non-null value are a bundle error, because there is then
    no single truth to score against.
    """
    current = by_event.get(record.event_id)
    if current is None:
        by_event[record.event_id] = record
        return
    _require(
        not (
            current.host is not None
            and record.host is not None
            and current.host != record.host
        ),
        f"event {record.event_id!r}: records {current.record_id!r} and "
        f"{record.record_id!r} disagree on host "
        f"({current.host!r} vs {record.host!r})",
    )
    _require(
        not (
            current.timestamp is not None
            and record.timestamp is not None
            and current.timestamp != record.timestamp
        ),
        f"event {record.event_id!r}: records {current.record_id!r} and "
        f"{record.record_id!r} disagree on timestamp",
    )
    by_event[record.event_id] = replace(
        current,
        host=current.host if current.host is not None else record.host,
        timestamp=current.timestamp
        if current.timestamp is not None
        else record.timestamp,
    )


def validate_bundle_document(document: object, schema_path: Path = BUNDLE_SCHEMA_PATH) -> None:
    """Check a parsed bundle against the published input schema."""
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))
    if not errors:
        return
    lines = []
    for error in errors:
        location = "$" + "".join(
            f"[{part}]" if isinstance(part, int) else f".{part}"
            for part in error.absolute_path
        )
        lines.append(f"{location}: {error.message}")
    raise BundleError("run bundle does not match run_bundle.schema.json:\n  " + "\n  ".join(lines))


def load_bundle(path: str | Path) -> RunBundle:
    """Read, validate, and shape one run bundle."""
    path = Path(path)
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BundleError(f"cannot read bundle {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise BundleError(f"bundle {path} is not valid JSON: {exc}") from exc

    validate_bundle_document(document)
    return _build_bundle(document)


def _build_bundle(document: dict) -> RunBundle:
    dataset = document["dataset"]
    hunter = document["hunter"]
    rollout_config = document["rollouts"]
    seeds = tuple(rollout_config["seeds"])

    k = rollout_config["k"]
    _require(k >= MIN_ROLLOUTS, f"k={k} is below the reportable minimum of {MIN_ROLLOUTS}")
    _require(
        len(seeds) == k,
        f"rollouts.k={k} but {len(seeds)} seeds were published; they must match",
    )
    _require(len(set(seeds)) == len(seeds), "rollout seeds must be unique")
    _require(
        len({ep["episode_id"] for ep in document["episodes"]}) == len(document["episodes"]),
        "episode ids must be unique",
    )

    records: dict[str, EvidenceRecord] = {}
    by_event: dict[str, EvidenceRecord] = {}
    for raw in document["evidence"]:
        record = EvidenceRecord(
            record_id=raw["record_id"],
            event_id=raw["event_id"],
            host=raw.get("host"),
            timestamp=_parse_time(raw.get("timestamp")),
            sha256=raw["sha256"],
        )
        _require(
            record.record_id not in records,
            f"duplicate evidence record_id {record.record_id!r}",
        )
        records[record.record_id] = record
        _merge_event_metadata(by_event, record)

    actions_scored = document["actions_scored"]
    cost_matrix = document.get("cost_matrix")
    if actions_scored:
        _require(
            cost_matrix is not None,
            "actions_scored is true, so cost_matrix must be published with the run",
        )

    episodes: list[Episode] = []
    for raw_episode in document["episodes"]:
        episode_id = raw_episode["episode_id"]
        rollouts: list[Rollout] = []
        for raw_rollout in raw_episode["rollouts"]:
            seed = raw_rollout["seed"]
            for raw_flag in raw_rollout["flags"]:
                _require(
                    raw_flag["record_id"] in records,
                    f"{episode_id}/seed {seed}: flag cites unknown record "
                    f"{raw_flag['record_id']!r}",
                )
            for raw_finding in raw_rollout["findings"]:
                for pointer in raw_finding["evidence"]:
                    _require(
                        pointer in records,
                        f"{episode_id}/seed {seed}: finding {raw_finding['finding_id']!r} "
                        f"cites unknown record {pointer!r}",
                    )
            raw_actions = raw_rollout.get("actions") or []
            raw_trace = raw_rollout["retrieval"]["trace"]
            _require(
                raw_rollout["retrieval"]["queries"] == len(raw_trace),
                f"{episode_id}/seed {seed}: retrieval.queries is "
                f"{raw_rollout['retrieval']['queries']} but the trace has "
                f"{len(raw_trace)} entr{'y' if len(raw_trace) == 1 else 'ies'}; "
                "query cost would be reported from a number the trace cannot support",
            )
            if actions_scored:
                _require(
                    raw_rollout.get("actions") is not None,
                    f"{episode_id}/seed {seed}: actions_scored is true but the "
                    "rollout records no actions; regret is undefined without them",
                )
            else:
                _require(
                    not raw_actions,
                    f"{episode_id}/seed {seed}: the rollout records "
                    f"{len(raw_actions)} action(s) but actions_scored is false; "
                    "drop the actions or score them with a cost matrix",
                )
            for raw_action in raw_actions:
                _require(
                    raw_action["target_event_id"] in by_event,
                    f"{episode_id}/seed {seed}: action {raw_action['action_id']!r} "
                    f"targets event {raw_action['target_event_id']!r}, which is not "
                    "in the evidence snapshot, so its cost cannot be judged",
                )

            rollouts.append(
                Rollout(
                    seed=seed,
                    flags=tuple(
                        Flag(
                            record_id=f["record_id"],
                            tactic=f.get("tactic"),
                            confidence=f.get("confidence"),
                        )
                        for f in raw_rollout["flags"]
                    ),
                    findings=tuple(
                        Finding(
                            finding_id=f["finding_id"],
                            evidence=tuple(f["evidence"]),
                            sufficient=f["sufficient"],
                        )
                        for f in raw_rollout["findings"]
                    ),
                    actions=tuple(
                        Action(action_id=a["action_id"], target_event_id=a["target_event_id"])
                        for a in raw_actions
                    ),
                    cost=Cost(
                        usd=raw_rollout["cost"]["usd"],
                        tokens_in=raw_rollout["cost"]["tokens_in"],
                        tokens_out=raw_rollout["cost"]["tokens_out"],
                        tool_calls=raw_rollout["cost"]["tool_calls"],
                        agent_turns=raw_rollout["cost"]["agent_turns"],
                        wall_clock_s=raw_rollout["cost"]["wall_clock_s"],
                    ),
                    retrieval=Retrieval(
                        queries=raw_rollout["retrieval"]["queries"],
                        trace=tuple(
                            RetrievalQuery(
                                query=item["query"],
                                result_ids=tuple(item["result_ids"]),
                            )
                            for item in raw_trace
                        ),
                    ),
                    first_hit_latency_s=raw_rollout.get("first_hit_latency_s"),
                )
            )

        found = {rollout.seed for rollout in rollouts}
        _require(
            len(rollouts) == k and found == set(seeds),
            f"{episode_id}: expected one rollout per published seed {list(seeds)}, "
            f"got {[r.seed for r in rollouts]}",
        )
        episodes.append(Episode(episode_id=episode_id, rollouts=tuple(rollouts)))

    leakage = tuple(
        LeakageAttestation(name=name, passed=raw["passed"], detail=raw.get("detail", ""))
        for name, raw in document["leakage"].items()
    )

    return RunBundle(
        experiment_id=document["experiment_id"],
        suite=document["suite"],
        actions_scored=actions_scored,
        dataset=DatasetRef(
            name=dataset["name"],
            version=dataset["version"],
            manifest_sha256=dataset["manifest_sha256"],
            holdout_split_id=dataset["holdout_split_id"],
            tolerance_s=dataset["tolerance_s"],
        ),
        hunter=HunterRef(
            name=hunter["name"],
            config_sha256=hunter["config_sha256"],
            provider=hunter["model"]["provider"],
            model_name=hunter["model"]["name"],
            model_version=hunter["model"]["version"],
            temperature=hunter["temperature"],
        ),
        rollouts=RolloutConfig(
            k=k,
            seeds=seeds,
            bootstrap_seed=rollout_config["bootstrap_seed"],
        ),
        budget=Budget(
            max_tool_calls=document["budget"]["max_tool_calls"],
            review_budget=document["budget"]["review_budget"],
        ),
        cost_matrix=cost_matrix,
        evidence=EvidenceSnapshot(records=records, by_event=by_event),
        episodes=tuple(episodes),
        leakage=leakage,
    )


def load_ground_truth(directory: str | Path, bundle: RunBundle) -> dict[str, "GroundTruth"]:
    """Load hidden ground truth for every episode in the bundle.

    Deliberately a separate argument from the bundle path. The harness names
    this directory after the run; the hunter never receives it (section 7).
    """
    from .credit import GroundTruth, GtStep

    directory = Path(directory)
    result: dict[str, GroundTruth] = {}
    for episode in bundle.episodes:
        path = directory / f"{episode.episode_id}.json"
        if not path.exists():
            raise BundleError(
                f"missing ground truth for {episode.episode_id!r}: expected {path}"
            )
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise BundleError(f"cannot read ground truth {path}: {exc}") from exc
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BundleError(f"ground truth {path} is not valid JSON: {exc}") from exc
        malicious = tuple(raw["malicious_event_ids"])
        steps = tuple(
            GtStep(
                step_id=step["step_id"],
                tactic=step["tactic"],
                event_ids=tuple(step.get("event_ids") or ()),
                context_event_ids=tuple(step.get("context_event_ids") or ()),
            )
            for step in raw.get("steps") or ()
        )
        _require(malicious, f"{path}: malicious_event_ids is empty")
        unknown = [
            event_id
            for event_id in malicious
            if event_id not in bundle.evidence.by_event
        ]
        _require(
            not unknown,
            f"{path}: ground-truth events {unknown} have no record in the evidence "
            "snapshot, so their host and timestamp cannot be resolved",
        )
        for step in steps:
            for event_id in step.event_ids:
                _require(
                    event_id in malicious,
                    f"{path}: step {step.step_id!r} names non-malicious event {event_id!r}",
                )
        result[episode.episode_id] = GroundTruth(
            episode_id=episode.episode_id,
            malicious_event_ids=malicious,
            steps=steps,
        )
    return result
