from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .validator import ValidationReport, validate_workspace


def _print_human(report: ValidationReport) -> None:
    status = "PASS" if report.valid else "FAIL"
    print(f"{status}: {report.root}")
    print(
        "counts: "
        + ", ".join(f"{name}={count}" for name, count in sorted(report.counts.items()))
    )
    if not report.findings:
        print("findings: none")
        return
    print("findings:")
    for finding in report.findings:
        location = f" [{finding.record_id}]" if finding.record_id else ""
        print(f"- {finding.rule_id} {finding.severity}{location}: {finding.message}")
        if finding.hint:
            print(f"  hint: {finding.hint}")


def _print_review_plan(report: ValidationReport, as_json: bool) -> None:
    gates = report.review_plan()
    if as_json:
        print(json.dumps({"root": report.root, "review_plan": gates}, indent=2))
        return
    if not gates:
        print("No review gates found.")
        return
    print(f"Review plan: {report.root}")
    for gate in gates:
        print(f"- {gate['id']} ({gate['status']}): task={gate.get('task_id', '')}")
        if gate["missing_evidence"]:
            print(f"  missing evidence: {', '.join(gate['missing_evidence'])}")
        elif gate["evidence"]:
            print(f"  evidence: {', '.join(gate['evidence'])}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentic-sdlc",
        description="Validate agentic SDLC control artifacts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("validate", "status", "review-plan"):
        cmd = sub.add_parser(command)
        cmd.add_argument("workspace", type=Path)
        cmd.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = validate_workspace(args.workspace)

    if args.command == "review-plan":
        _print_review_plan(report, args.as_json)
    elif args.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_human(report)

    return 0 if report.valid else 1

