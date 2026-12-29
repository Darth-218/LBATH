#!/usr/bin/env python3
"""Export a validated SCORECARD-v1 document to results/ and figures/.

The exporter is deliberately downstream of the frozen evaluator contract: it
reads one scorecard and writes documented JSON, CSV, Markdown, and deterministic
SVG files. It never scores a run, calls a model, or invents values. ``--check``
verifies that committed generated files match the scorecard.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RESULTS_DIR = REPO_ROOT / "results"

CSV_FIELDS = [
    "experiment",
    "suite",
    "episode_id",
    "seed",
    "recall_graded",
    "recall_strict",
    "attack_step_coverage",
    "evidence_quality",
    "findings",
    "pointers",
    "pointers_valid",
    "sufficient",
    "cost_usd",
    "tokens_in",
    "tokens_out",
    "tool_calls",
    "agent_turns",
    "wall_clock_s",
    "regret",
    "precision",
    "f1",
    "flags_per_episode",
    "queries",
    "first_hit_latency_s",
    "precision_at_budget",
]


def _md_escape(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _fmt(number: float | None, digits: int = 4) -> str:
    if number is None:
        return "n/a"
    return f"{float(number):.{digits}f}"


def _csv_cell(value: object) -> object:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def rollout_rows(scorecard: dict) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seeds = scorecard["rollouts"]["seeds"]
    for episode in scorecard["episodes"]:
        scores = {row["seed"]: row for row in episode["rollout_scores"]}
        metrics = {row["seed"]: row for row in episode["per_rollout_metrics"]}
        for seed in seeds:
            score = scores[seed]
            rollout = metrics[seed]
            evidence = rollout["evidence"]
            cost = rollout["cost"]
            diagnostics = rollout.get("diagnostics", {})
            rows.append(
                {
                    "experiment": scorecard["experiment_id"],
                    "suite": scorecard["suite"],
                    "episode_id": episode["episode_id"],
                    "seed": seed,
                    "recall_graded": score["recall_graded"],
                    "recall_strict": score["recall_strict"],
                    "attack_step_coverage": score["attack_step_coverage"],
                    "evidence_quality": evidence.get("quality"),
                    "findings": evidence["findings"],
                    "pointers": evidence["pointers"],
                    "pointers_valid": evidence["pointers_valid"],
                    "sufficient": evidence["sufficient"],
                    "cost_usd": cost["usd"],
                    "tokens_in": cost["tokens_in"],
                    "tokens_out": cost["tokens_out"],
                    "tool_calls": cost["tool_calls"],
                    "agent_turns": cost["agent_turns"],
                    "wall_clock_s": cost["wall_clock_s"],
                    "regret": rollout.get("regret"),
                    "precision": diagnostics.get("precision"),
                    "f1": diagnostics.get("f1"),
                    "flags_per_episode": diagnostics.get("flags_per_episode"),
                    "queries": diagnostics.get("queries"),
                    "first_hit_latency_s": diagnostics.get("first_hit_latency_s"),
                    "precision_at_budget": diagnostics.get("precision_at_budget"),
                }
            )
    return rows


def render_csv(scorecard: dict) -> str:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in rollout_rows(scorecard):
        writer.writerow({field: _csv_cell(row[field]) for field in CSV_FIELDS})
    return buffer.getvalue()


def build_result_document(
    scorecard: dict,
    *,
    title: str,
    status: str,
    decision: str,
) -> dict:
    return {
        "experiment": scorecard["experiment_id"],
        "title": title,
        "status": status,
        "suite": scorecard["suite"],
        "contract_version": scorecard["contract_version"],
        "decision": decision,
        "scorecard": scorecard,
    }


def _episode_means(episode: dict) -> dict[str, float | None]:
    rows = episode["rollout_scores"]
    metrics = episode["per_rollout_metrics"]

    def mean(values: list[float | None]) -> float | None:
        present = [value for value in values if value is not None]
        return sum(present) / len(present) if present else None

    return {
        "count": float(len(rows)),
        "recall_graded": mean([row["recall_graded"] for row in rows]),
        "recall_strict": mean([row["recall_strict"] for row in rows]),
        "attack_step_coverage": mean([row["attack_step_coverage"] for row in rows]),
        "evidence_quality": mean([row["evidence"]["quality"] for row in metrics]),
        "cost_usd": mean([row["cost"]["usd"] for row in metrics]),
    }


def render_markdown(
    scorecard: dict,
    *,
    title: str,
    status: str,
    decision: str,
) -> str:
    experiment = scorecard["experiment_id"]
    dataset = scorecard["dataset"]
    hunter = scorecard["hunter"]
    model = hunter["model"]
    rollouts = scorecard["rollouts"]
    budget = scorecard["budget"]
    aggregate = scorecard["aggregate"]
    macro = aggregate["macro"]
    lines: list[str] = [
        f"# {experiment} — {_md_escape(title)}",
        "",
    ]
    if status == "fixture":
        lines.extend(
            [
                "> **Fixture only — not a paper measurement.** Deterministic smoke "
                "outputs exercise the evaluator and exporter; no model was called.",
                "",
            ]
        )
    lines.extend(
        [
            f"**Status:** `{_md_escape(status)}`",
            "",
            f"**Decision:** {_md_escape(decision)}",
            "",
            "## Provenance",
            "",
            f"- **Contract:** {scorecard['contract_version']} (schema {scorecard['schema_version']})",
            f"- **Suite:** {scorecard['suite']}",
            f"- **Dataset:** {dataset['name']} {dataset['version']}; manifest `{dataset['manifest_sha256']}`; split `{dataset['holdout_split_id']}`",
            f"- **Hunter:** {hunter['name']}; config `{hunter['config_sha256']}`",
            f"- **Model:** {model['provider']}:{model['name']}@{model['version']}; temperature {hunter['temperature']}",
            f"- **Rollouts:** K={rollouts['k']}; seeds {', '.join(str(seed) for seed in rollouts['seeds'])}; bootstrap seed {rollouts['bootstrap_seed']}",
            f"- **Budget:** max {budget['max_tool_calls']} tool calls; review budget {budget['review_budget']}",
            f"- **Actions scored:** {str(scorecard['actions_scored']).lower()}",
            f"- **Generated:** {scorecard['audit']['generated_at']}; evaluator {scorecard['audit']['evaluator_version']}",
            "",
            "## Leakage checks",
            "",
            "| Check | Passed | Detail |",
            "| --- | --- | --- |",
        ]
    )
    for check in scorecard["audit"]["leakage_checks"]:
        lines.append(
            f"| {check['name']} | {'yes' if check['passed'] else 'no'} | "
            f"{_md_escape(check.get('detail', ''))} |"
        )

    lines.extend(
        [
            "",
            "## Macro metrics",
            "",
            "| Metric | Mean | 95% CI low | 95% CI high |",
            "| --- | ---: | ---: | ---: |",
        ]
    )
    metric_rows = [
        ("Graded recall", "recall_graded", 4),
        ("Strict recall", "recall_strict", 4),
        ("Attack-step coverage", "attack_step_coverage", 4),
        ("Evidence quality", "evidence_quality", 4),
        ("Cost (USD)", "cost_usd", 6),
        ("Regret", "regret", 4),
    ]
    for label, key, digits in metric_rows:
        interval = macro[key]
        if interval is None:
            lines.append(f"| {label} | n/a | n/a | n/a |")
        else:
            lines.append(
                f"| {label} | {_fmt(interval['mean'], digits)} | "
                f"{_fmt(interval['ci95_low'], digits)} | {_fmt(interval['ci95_high'], digits)} |"
            )
    lines.extend(
        [
            "",
            f"**Composite score:** {_fmt(aggregate['score'], 4)}",
            "",
            f"**Bars:** {'passed' if aggregate['passed'] else 'not passed'}",
        ]
    )
    if aggregate.get("failed_bars"):
        lines.append("")
        lines.append(
            "**Failed bars:** " + "; ".join(_md_escape(bar) for bar in aggregate["failed_bars"])
        )

    lines.extend(
        [
            "",
            "## Per-tactic recall",
            "",
            "| Tactic | Steps covered / total | Graded recall |",
            "| --- | ---: | ---: |",
        ]
    )
    for row in aggregate["per_tactic_recall"]:
        lines.append(
            f"| {_md_escape(row['tactic'])} | {row['steps_covered']}/{row['steps_total']} | "
            f"{_fmt(row['recall'], 4)} |"
        )
    lines.extend(
        [
            "",
            f"[Per-tactic recall figure](figures/{experiment}-per-tactic.svg)",
            "",
            "## Episodes",
            "",
            "| Episode | Rollouts | Graded recall | Strict recall | Step coverage | Quality | Cost (USD) |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for episode in scorecard["episodes"]:
        means = _episode_means(episode)
        lines.append(
            f"| `{episode['episode_id']}` | {int(means['count'])} | "
            f"{_fmt(means['recall_graded'])} | {_fmt(means['recall_strict'])} | "
            f"{_fmt(means['attack_step_coverage'])} | {_fmt(means['evidence_quality'])} | "
            f"{_fmt(means['cost_usd'], 6)} |"
        )
    lines.extend(
        [
            "",
            "Generated from the scorecard JSON. Do not hand-edit.",
            "",
        ]
    )
    return "\n".join(lines)


def render_per_tactic_svg(
    scorecard: dict,
    *,
    status: str = "fixture",
) -> str:
    experiment = scorecard["experiment_id"]
    rows = scorecard["aggregate"]["per_tactic_recall"]
    width = 760
    left = 165
    right = 130
    top = 68
    row_height = 36
    bottom = 42
    plot_width = width - left - right
    plot_bottom = top + len(rows) * row_height
    height = plot_bottom + bottom
    subtitle = f"{scorecard['suite']} — per-tactic graded recall"
    if status == "fixture":
        subtitle += " — fixture only, not a paper measurement"

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">',
        f'<title id="title">{xml_escape(experiment)} per-tactic recall</title>',
        f'<desc id="desc">Graded recall for each tactic in {xml_escape(experiment)}.</desc>',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="24" y="27" font-family="sans-serif" font-size="18" '
        f'font-weight="600" fill="#0f172a">{xml_escape(experiment)}</text>',
        f'<text x="24" y="47" font-family="sans-serif" font-size="12" '
        f'fill="#64748b">{xml_escape(subtitle)}</text>',
    ]
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        x = left + tick * plot_width
        parts.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{plot_bottom}" '
            f'stroke="#e2e8f0" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x:.1f}" y="{plot_bottom + 18}" text-anchor="middle" '
            f'font-family="sans-serif" font-size="11" fill="#64748b">{tick:.2f}</text>'
        )
    parts.append(
        f'<line x1="{left}" y1="{plot_bottom}" x2="{left + plot_width}" y2="{plot_bottom}" '
        f'stroke="#475569" stroke-width="1"/>'
    )
    for index, row in enumerate(rows):
        y = top + index * row_height
        bar_width = max(0.0, min(1.0, float(row["recall"]))) * plot_width
        label = f"{row['tactic']} ({row['steps_covered']}/{row['steps_total']})"
        parts.append(
            f'<text x="{left - 10}" y="{y + 21}" text-anchor="end" '
            f'font-family="sans-serif" font-size="12" fill="#0f172a">{xml_escape(label)}</text>'
        )
        parts.append(
            f'<rect x="{left}" y="{y + 8}" width="{bar_width:.1f}" height="18" '
            f'rx="2" fill="#2563eb"/>'
        )
        parts.append(
            f'<text x="{left + bar_width + 6:.1f}" y="{y + 21}" '
            f'font-family="sans-serif" font-size="11" fill="#334155">'
            f'{float(row["recall"]):.2f}</text>'
        )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def render_outputs(
    scorecard: dict,
    *,
    title: str,
    status: str,
    decision: str,
) -> dict[str, bytes]:
    experiment = scorecard["experiment_id"]
    document = build_result_document(
        scorecard, title=title, status=status, decision=decision
    )
    return {
        f"{experiment}.json": (json.dumps(document, indent=2) + "\n").encode("utf-8"),
        f"{experiment}.csv": render_csv(scorecard).encode("utf-8"),
        f"{experiment}.md": render_markdown(
            scorecard, title=title, status=status, decision=decision
        ).encode("utf-8"),
        f"figures/{experiment}-per-tactic.svg": render_per_tactic_svg(
            scorecard, status=status
        ).encode("utf-8"),
    }


def write_outputs(rendered: dict[str, bytes], results_dir: Path) -> list[Path]:
    written: list[Path] = []
    for relative, content in sorted(rendered.items()):
        path = Path(results_dir) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        written.append(path)
    return written


def check_outputs(rendered: dict[str, bytes], results_dir: Path) -> list[str]:
    problems: list[str] = []
    for relative, content in sorted(rendered.items()):
        path = Path(results_dir) / relative
        if not path.is_file():
            problems.append(f"missing {path}")
        elif path.read_bytes() != content:
            problems.append(f"stale {path}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scorecard", help="validated SCORECARD-v1 JSON file")
    parser.add_argument("--title", required=True)
    parser.add_argument("--status", default="fixture", choices=("fixture", "completed"))
    parser.add_argument("--decision", default="fixture only; not a paper result")
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    try:
        document = json.loads(Path(args.scorecard).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"export: cannot read scorecard: {exc}", file=sys.stderr)
        return 1
    scorecard = document
    try:
        if isinstance(document, dict) and "scorecard" in document and "experiment" in document:
            scorecard = document["scorecard"]
        from lbath_eval import validate_scorecard

        validate_scorecard(scorecard)
    except Exception as exc:  # noqa: BLE001
        print(f"export: invalid scorecard: {exc}", file=sys.stderr)
        return 1

    rendered = render_outputs(
        scorecard, title=args.title, status=args.status, decision=args.decision
    )
    if args.check:
        problems = check_outputs(rendered, args.results_dir)
        if problems:
            for problem in problems:
                print(f"export: {problem}", file=sys.stderr)
            return 1
        print(f"export: clean — {len(rendered)} generated files match")
        return 0
    written = write_outputs(rendered, args.results_dir)
    print(f"export: wrote {len(written)} files under {args.results_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
