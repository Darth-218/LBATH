from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Mapping

from telemetry.tools import ReadTools, Search, Status

from .audit import HuntAudit
from .checkpoint import CheckpointStore, HuntState
from .errors import Domain, ErrorCode, HuntError, from_tool_status
from .fallback import FallbackRung, next_fallback
from .model import Model
from .policy import Budget, RetryPolicy


@dataclass
class EpisodeResult:
    hunt_id: str
    episode_id: str
    seed: int
    status: str
    plan_version: int
    steps: int
    retries: int
    fallbacks: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    audit_events: int = 0
    error: dict[str, Any] | None = None


class HuntLoop:
    """Small reliable hunt loop over ReadTools.

    It is intentionally narrow: it does not embed hidden ground truth and it
    only reads through the existing scoped ReadTools/Retriever boundary.
    """

    def __init__(
        self,
        *,
        tools: ReadTools,
        model: Model,
        policy: RetryPolicy | None = None,
        budget: Budget | None = None,
        audit: HuntAudit | None = None,
        checkpoints: CheckpointStore | None = None,
    ):
        self.tools = tools
        self.model = model
        self.budget = budget or Budget()
        self.policy = policy or RetryPolicy(self.budget, seed=tools._seed)
        db = tools._db
        self.audit = audit or HuntAudit(db)
        self.checkpoints = checkpoints or CheckpointStore(db)

    def _emit(self, state: HuntState, event: str, *, err: HuntError | None = None, attempt: int = 0, detail: dict[str, Any] | None = None):
        self.audit.append(
            hunt=state.hunt_id,
            episode=state.episode_id,
            seed=state.seed,
            plan_version=state.plan_version,
            step=state.step,
            event=event,
            attempt=attempt,
            domain=None if err is None else err.domain.value,
            code=None if err is None else err.code.value,
            retryable=None if err is None else err.retryable,
            detail=detail or (err.to_dict() if err else {}),
        )

    def _model_action(self, state: HuntState, *, repair: HuntError | None = None) -> dict[str, Any]:
        messages = [
            {"role": "system", "content": "Return a JSON action. Do not guess evidence."},
            {"role": "user", "content": {"episode": state.episode_id, "step": state.step, "plan_version": state.plan_version, "repair": None if repair is None else repair.to_dict()}},
        ]
        out = self.model.complete(messages=messages, schema={"type": "object"}, seed=state.seed)
        if not isinstance(out, Mapping):
            raise HuntError(Domain.MODEL, ErrorCode.MODEL_MALFORMED, "model returned non-object", fallback=True)
        kind = out.get("kind")
        if kind not in ("search", "stop", "abstain"):
            raise HuntError(Domain.MODEL, ErrorCode.MODEL_SCHEMA_INVALID, f"unsupported action kind: {kind!r}", fallback=True)
        return dict(out)

    def _run_search(self, state: HuntState, action: Mapping[str, Any]) -> dict[str, Any]:
        try:
            query = Search(
                start=action["start"],
                end=action["end"],
                code=action.get("code"),
                limit=int(action.get("limit", 10)),
            )
        except Exception as e:
            raise HuntError(Domain.VALIDATION, ErrorCode.VALIDATION_SCHEMA, f"invalid search action: {e}", fallback=True, cause=e)
        result = self.tools.search(query)
        if result.status != Status.OK:
            raise from_tool_status(result.status, "search")
        obs = [asdict(o) for o in result.observations]
        return {"status": result.status.value, "observations": obs, "truncated": result.truncated}

    def run(self, *, hunt_id: str, episode_id: str, seed: int, evidence_cutoff: int, max_steps: int = 5) -> EpisodeResult:
        state = self.checkpoints.resume(hunt_id, episode_id=episode_id, seed=seed, evidence_cutoff=evidence_cutoff)
        if state is None:
            state = HuntState(hunt_id=hunt_id, episode_id=episode_id, seed=seed, evidence_cutoff=evidence_cutoff)
            self._emit(state, "state", detail={"status": state.status})
            self.checkpoints.save(state)

        fallbacks: list[dict[str, Any]] = []
        while state.step < max_steps and state.status not in ("done", "abstained", "failed"):
            state.status = "planning"
            state.step += 1
            self._emit(state, "state", detail={"status": state.status})
            repair = None
            attempted_repair = False
            action = None
            # model/validation stage with bounded retry
            for attempt in range(1, self.budget.max_model_retries + 2):
                try:
                    action = self._model_action(state, repair=repair)
                    self._emit(state, "model_action", attempt=attempt, detail={"action": action})
                    break
                except HuntError as err:
                    self._emit(state, "error", err=err, attempt=attempt)
                    if self.policy.can_retry("model", attempt, err):
                        delay = self.policy.backoff(attempt)
                        self._emit(state, "retry", err=err, attempt=attempt, detail={"delay_s": delay})
                        state.budgets_used["retries"] += 1
                        continue
                    fb = next_fallback(err, attempted_repair=attempted_repair)
                    self._emit(state, "fallback", err=err, attempt=attempt, detail={"rung": fb.rung.value, "reason": fb.reason})
                    fallbacks.append({"step": state.step, "rung": fb.rung.value, "code": err.code.value})
                    if fb.rung == FallbackRung.REPAIR and not attempted_repair:
                        attempted_repair = True
                        repair = err
                        continue
                    action = fb.action
                    break
            if action is None:
                action = {"kind": "abstain"}

            if action.get("kind") == "stop":
                state.status = "done"
                state.outcome = {"kind": "stop"}
                self._emit(state, "state", detail={"status": state.status})
                self.checkpoints.save(state)
                break
            if action.get("kind") == "abstain":
                state.status = "abstained"
                state.outcome = {"kind": "abstain", "reason": action.get("error")}
                self._emit(state, "state", detail={"status": state.status})
                self.checkpoints.save(state)
                break

            # tool stage with bounded retry
            state.status = "acting"
            self._emit(state, "state", detail={"status": state.status, "kind": action.get("kind")})
            tool_ok = False
            for attempt in range(1, self.budget.max_tool_retries + 2):
                try:
                    observation = self._run_search(state, action)
                    state.budgets_used["tool_calls"] += 1
                    state.completed.append({"step": state.step, "action": action, "observation": observation})
                    self._emit(state, "observation", attempt=attempt, detail={"count": len(observation["observations"]), "truncated": observation["truncated"]})
                    tool_ok = True
                    break
                except HuntError as err:
                    self._emit(state, "error", err=err, attempt=attempt)
                    if self.policy.can_retry("tool", attempt, err):
                        delay = self.policy.backoff(attempt)
                        self._emit(state, "retry", err=err, attempt=attempt, detail={"delay_s": delay})
                        state.budgets_used["retries"] += 1
                        continue
                    fb = next_fallback(err, attempted_repair=True)
                    self._emit(state, "fallback", err=err, attempt=attempt, detail={"rung": fb.rung.value, "reason": fb.reason})
                    fallbacks.append({"step": state.step, "rung": fb.rung.value, "code": err.code.value})
                    if fb.rung == FallbackRung.ABSTAIN:
                        state.status = "abstained"
                        state.last_error = err.to_dict()
                        state.outcome = {"kind": "abstain", "reason": err.code.value}
                    break
            self.checkpoints.save(state)
            if not tool_ok and state.status == "abstained":
                break
            state.status = "validating"
            self._emit(state, "state", detail={"status": state.status})
            self.checkpoints.save(state)

        if state.status not in ("done", "abstained", "failed"):
            state.status = "done"
            state.outcome = state.outcome or {"kind": "max_steps"}
            self._emit(state, "state", detail={"status": state.status})
            self.checkpoints.save(state)

        events = self.audit.verify(state.hunt_id)
        return EpisodeResult(
            hunt_id=state.hunt_id,
            episode_id=state.episode_id,
            seed=state.seed,
            status=state.status,
            plan_version=state.plan_version,
            steps=state.step,
            retries=state.budgets_used.get("retries", 0),
            fallbacks=fallbacks,
            findings=[c for c in state.completed],
            audit_events=len(events),
            error=state.last_error,
        )
