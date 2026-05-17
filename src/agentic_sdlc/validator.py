from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
import json
import re
from typing import Any, Iterable


EXPECTED_FILES = {
    "tasks.jsonl": "task",
    "events.jsonl": "event",
    "artifacts.jsonl": "artifact",
    "handoffs.jsonl": "handoff",
    "returns.jsonl": "return_resume",
    "review_gates.jsonl": "review_gate",
    "memory_candidates.jsonl": "memory_candidate",
    "ownership_claims.jsonl": "ownership_claim",
    "privacy_boundaries.jsonl": "privacy_boundary",
}

BASE_REQUIRED = {
    "schema_version",
    "artifact_type",
    "id",
    "created_at",
    "provenance",
    "privacy_classification",
}

PRIVACY_CLASSES = {"public", "internal", "sensitive", "secret", "forbidden"}
TASK_STATUSES = {"planned", "active", "blocked", "done", "abandoned"}
GATE_STATUSES = {"pending", "passed", "failed", "waived"}
CHECK_STATUSES = {"passed", "failed", "skipped", "waived"}

SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"ghp_[A-Za-z0-9_]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

PRIVATE_PATH_PATTERNS = [
    re.compile(r"C:\\Users\\[^\\]+\\(?:Desktop|Documents|Downloads|AppData|\.ssh)", re.IGNORECASE),
    re.compile(r"C:/Users/[^/]+/(?:Desktop|Documents|Downloads|AppData|\.ssh)", re.IGNORECASE),
    re.compile(r"/home/[^/]+/\.ssh", re.IGNORECASE),
]

RAW_TRANSCRIPT_MARKERS = ("rollout-", "\"event_msg\"", "\"session_meta\"", "type\":\"event_msg")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    record_id: str | None = None
    path: str | None = None
    hint: str | None = None


@dataclass
class ValidationReport:
    root: str
    counts: dict[str, int]
    findings: list[Finding]
    records: dict[str, list[dict[str, Any]]]

    @property
    def valid(self) -> bool:
        return not any(f.severity == "error" for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "valid": self.valid,
            "counts": self.counts,
            "findings": [asdict(f) for f in self.findings],
        }

    def review_plan(self) -> list[dict[str, Any]]:
        artifacts = {r["id"] for r in self.records.get("artifact", []) if "id" in r}
        plan: list[dict[str, Any]] = []
        for gate in self.records.get("review_gate", []):
            evidence = list(gate.get("evidence", []))
            missing = [item for item in evidence if item not in artifacts]
            if gate.get("required_evidence") and not evidence:
                missing.extend(gate.get("required_evidence", []))
            plan.append(
                {
                    "id": gate.get("id"),
                    "task_id": gate.get("task_id"),
                    "status": gate.get("status"),
                    "gate_type": gate.get("gate_type"),
                    "evidence": evidence,
                    "missing_evidence": missing,
                }
            )
        return plan


def validate_workspace(root: str | Path) -> ValidationReport:
    root_path = Path(root)
    findings: list[Finding] = []
    records = _load_records(root_path, findings)
    _validate_record_shapes(records, findings)
    _validate_references(records, findings)
    _validate_task_graph(records, findings)
    _validate_resumes(records, findings)
    _validate_handoffs(records, findings)
    _validate_review_gates(records, findings)
    _validate_ownership(records, findings)
    _validate_privacy(records, findings)
    _validate_required_checks(records, findings)

    counts = {artifact_type: len(items) for artifact_type, items in sorted(records.items())}
    return ValidationReport(
        root=str(root_path),
        counts=counts,
        findings=sorted(findings, key=lambda f: (f.rule_id, f.record_id or "", f.message)),
        records=records,
    )


def _load_records(root: Path, findings: list[Finding]) -> dict[str, list[dict[str, Any]]]:
    records: dict[str, list[dict[str, Any]]] = {kind: [] for kind in EXPECTED_FILES.values()}
    if not root.exists() or not root.is_dir():
        findings.append(
            Finding("ASDLC001", "error", f"workspace does not exist or is not a directory: {root}")
        )
        return records
    for file_name, expected_type in EXPECTED_FILES.items():
        path = root / file_name
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as exc:
                    findings.append(
                        Finding(
                            "ASDLC001",
                            "error",
                            f"invalid JSONL at {file_name}:{line_number}: {exc.msg}",
                            path=str(path),
                        )
                    )
                    continue
                if not isinstance(value, dict):
                    findings.append(
                        Finding(
                            "ASDLC001",
                            "error",
                            f"record at {file_name}:{line_number} is not an object",
                            path=str(path),
                        )
                    )
                    continue
                value["_source_file"] = file_name
                value["_expected_type"] = expected_type
                records[expected_type].append(value)
    return records


def _validate_record_shapes(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    seen: dict[str, str] = {}
    for expected_type, items in records.items():
        for record in items:
            record_id = record.get("id")
            missing = sorted(BASE_REQUIRED - set(record))
            if missing:
                findings.append(
                    Finding(
                        "ASDLC001",
                        "error",
                        f"missing required fields: {', '.join(missing)}",
                        record_id=record_id,
                        path=record.get("_source_file"),
                    )
                )
            if record.get("artifact_type") != expected_type:
                findings.append(
                    Finding(
                        "ASDLC001",
                        "error",
                        f"artifact_type must be '{expected_type}'",
                        record_id=record_id,
                        path=record.get("_source_file"),
                    )
                )
            if not isinstance(record.get("provenance"), dict):
                findings.append(
                    Finding("ASDLC001", "error", "provenance must be an object", record_id=record_id)
                )
            if record.get("privacy_classification") not in PRIVACY_CLASSES:
                findings.append(
                    Finding(
                        "ASDLC001",
                        "error",
                        "privacy_classification is invalid",
                        record_id=record_id,
                    )
                )
            if expected_type == "task" and record.get("status") not in TASK_STATUSES:
                findings.append(Finding("ASDLC001", "error", "task status is invalid", record_id=record_id))
            if expected_type == "review_gate" and record.get("status") not in GATE_STATUSES:
                findings.append(Finding("ASDLC001", "error", "review gate status is invalid", record_id=record_id))
            if record_id:
                if record_id in seen:
                    findings.append(
                        Finding(
                            "ASDLC001",
                            "error",
                            f"duplicate id also found in {seen[record_id]}",
                            record_id=record_id,
                        )
                    )
                seen[record_id] = record.get("_source_file", expected_type)


def _validate_references(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    tasks = _by_id(records["task"])
    gates = _by_id(records["review_gate"])
    returns = _by_id(records["return_resume"])
    artifacts = _by_id(records["artifact"])
    handoffs = _by_id(records["handoff"])
    events = _by_id(records["event"])

    for task in records["task"]:
        for dep_id in _as_list(task.get("depends_on")):
            if dep_id not in tasks:
                findings.append(Finding("ASDLC002", "error", f"missing dependency task: {dep_id}", record_id=task.get("id")))
        for gate_id in _as_list(task.get("review_gate_ids")):
            if gate_id not in gates:
                findings.append(Finding("ASDLC002", "error", f"missing review gate: {gate_id}", record_id=task.get("id")))
        resume_id = task.get("current_resume_id")
        if resume_id and resume_id not in returns:
            findings.append(Finding("ASDLC002", "error", f"missing return/resume packet: {resume_id}", record_id=task.get("id")))

    for collection_name in ("event", "handoff", "return_resume", "review_gate", "ownership_claim"):
        for record in records[collection_name]:
            task_id = record.get("task_id")
            if task_id and task_id not in tasks:
                findings.append(
                    Finding("ASDLC002", "error", f"missing task referenced by {collection_name}: {task_id}", record_id=record.get("id"))
                )

    for resume in records["return_resume"]:
        event_id = resume.get("last_seen_event_id")
        if event_id and event_id not in events:
            findings.append(Finding("ASDLC002", "error", f"missing last_seen_event_id: {event_id}", record_id=resume.get("id")))
        handoff_id = resume.get("handoff_id")
        if handoff_id and handoff_id not in handoffs:
            findings.append(Finding("ASDLC002", "error", f"missing handoff_id: {handoff_id}", record_id=resume.get("id")))

    for gate in records["review_gate"]:
        for evidence_id in _as_list(gate.get("evidence")):
            if evidence_id not in artifacts and evidence_id not in events:
                findings.append(Finding("ASDLC002", "error", f"missing evidence record: {evidence_id}", record_id=gate.get("id")))


def _validate_task_graph(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    tasks = _by_id(records["task"])
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str, path: list[str]) -> None:
        if task_id in visiting:
            findings.append(Finding("ASDLC003", "error", "task dependency cycle: " + " -> ".join(path + [task_id]), record_id=task_id))
            return
        if task_id in visited or task_id not in tasks:
            return
        visiting.add(task_id)
        for dep_id in _as_list(tasks[task_id].get("depends_on")):
            visit(dep_id, path + [task_id])
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in tasks:
        visit(task_id, [])


def _validate_resumes(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    latest_by_task: dict[str, dict[str, Any]] = {}
    for event in records["event"]:
        task_id = event.get("task_id")
        if not task_id:
            continue
        current = latest_by_task.get(task_id)
        if current is None or int(event.get("sequence", 0)) > int(current.get("sequence", 0)):
            latest_by_task[task_id] = event

    for resume in records["return_resume"]:
        task_id = resume.get("task_id")
        latest = latest_by_task.get(task_id)
        if latest and resume.get("last_seen_event_id") != latest.get("id"):
            findings.append(
                Finding(
                    "ASDLC004",
                    "error",
                    f"resume saw {resume.get('last_seen_event_id')} but latest event is {latest.get('id')}",
                    record_id=resume.get("id"),
                    hint="Refresh resume context before continuing work.",
                )
            )


def _validate_handoffs(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    for handoff in records["handoff"]:
        missing: list[str] = []
        for field in ("objective", "allowed_paths", "return_contract", "evidence_required"):
            if not handoff.get(field):
                missing.append(field)
        if missing:
            findings.append(
                Finding("ASDLC005", "error", f"handoff missing: {', '.join(missing)}", record_id=handoff.get("id"))
            )
        for path in _as_list(handoff.get("allowed_paths")):
            if _is_overbroad_path(path):
                findings.append(
                    Finding(
                        "ASDLC005",
                        "error",
                        f"allowed path is overbroad: {path}",
                        record_id=handoff.get("id"),
                        hint="Use narrow repo-relative paths.",
                    )
                )


def _validate_review_gates(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    for gate in records["review_gate"]:
        if gate.get("status") not in ("passed", "waived"):
            rule = "ASDLC006" if gate.get("gate_type") == "backward_pass" else "ASDLC010"
            findings.append(
                Finding(rule, "error", f"review gate is not passed: {gate.get('status')}", record_id=gate.get("id"))
            )
        if gate.get("status") == "passed" and not _as_list(gate.get("evidence")):
            findings.append(Finding("ASDLC010", "error", "passed review gate has no evidence", record_id=gate.get("id")))


def _validate_ownership(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    claims = records["ownership_claim"]
    for index, left in enumerate(claims):
        for right in claims[index + 1 :]:
            if left.get("owner") == right.get("owner"):
                continue
            if left.get("coordination_id") and left.get("coordination_id") == right.get("coordination_id"):
                continue
            for left_path in _as_list(left.get("paths")):
                for right_path in _as_list(right.get("paths")):
                    if _paths_overlap(left_path, right_path):
                        findings.append(
                            Finding(
                                "ASDLC007",
                                "error",
                                f"ownership overlap: {left.get('owner')} and {right.get('owner')} both claim {left_path} / {right_path}",
                                record_id=left.get("id"),
                                hint="Add coordination_id or split file ownership.",
                            )
                        )


def _validate_privacy(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    for items in records.values():
        for record in items:
            record_id = record.get("id")
            if record.get("privacy_classification") in {"secret", "forbidden"}:
                findings.append(
                    Finding("ASDLC008", "error", "secret or forbidden record cannot be persisted", record_id=record_id)
                )
            for value in _walk_strings(record):
                if any(pattern.search(value) for pattern in SECRET_PATTERNS):
                    findings.append(Finding("ASDLC008", "error", "secret-like value detected", record_id=record_id))
                    break
                if any(pattern.search(value) for pattern in PRIVATE_PATH_PATTERNS):
                    findings.append(Finding("ASDLC008", "error", "private absolute path detected", record_id=record_id))
                    break
                if any(marker in value for marker in RAW_TRANSCRIPT_MARKERS):
                    findings.append(Finding("ASDLC008", "error", "raw transcript marker detected", record_id=record_id))
                    break


def _validate_required_checks(records: dict[str, list[dict[str, Any]]], findings: list[Finding]) -> None:
    artifacts = _by_id(records["artifact"])
    for artifact in records["artifact"]:
        if artifact.get("artifact_kind") != "test_result" or not artifact.get("required"):
            continue
        status = artifact.get("status")
        if status not in CHECK_STATUSES:
            findings.append(Finding("ASDLC001", "error", "check status is invalid", record_id=artifact.get("id")))
        if status == "skipped":
            waiver_id = artifact.get("waiver_id")
            waiver = artifacts.get(waiver_id) if waiver_id else None
            if not waiver or waiver.get("artifact_kind") != "waiver":
                findings.append(
                    Finding(
                        "ASDLC009",
                        "error",
                        "required check was skipped without waiver",
                        record_id=artifact.get("id"),
                    )
                )


def _by_id(items: Iterable[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["id"]: item for item in items if item.get("id")}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _is_overbroad_path(path: Any) -> bool:
    if not isinstance(path, str):
        return True
    normalized = path.replace("\\", "/").strip()
    lowered = normalized.lower()
    return (
        normalized in {"", ".", "./", "*", "**", "**/*", "/", "~", "$HOME"}
        or lowered == "c:/users"
        or re.fullmatch(r"c:/users/[^/]+", lowered) is not None
    )


def _paths_overlap(left: Any, right: Any) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    left_norm = left.replace("\\", "/").rstrip("/")
    right_norm = right.replace("\\", "/").rstrip("/")
    return left_norm == right_norm or left_norm.startswith(right_norm + "/") or right_norm.startswith(left_norm + "/")


def _walk_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)
