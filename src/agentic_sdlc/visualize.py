from __future__ import annotations

from dataclasses import asdict, dataclass
from html import escape
import json
import re
from typing import Any, Iterable

from .validator import Finding, ValidationReport


NODE_TYPE_ORDER = {
    "task": 0,
    "handoff": 1,
    "event": 2,
    "return_resume": 3,
    "review_gate": 4,
    "artifact": 5,
    "ownership_claim": 6,
    "privacy_boundary": 7,
    "memory_candidate": 8,
    "missing": 9,
}

SAFE_METADATA_FIELDS = {
    "privacy_classification",
    "status",
    "artifact_kind",
    "gate_type",
    "event_type",
    "sequence",
    "task_id",
    "depends_on",
    "review_gate_ids",
    "current_resume_id",
    "handoff_id",
    "last_seen_event_id",
    "required_evidence",
    "evidence",
    "missing_evidence",
    "required",
    "command",
    "owner",
    "allowed_paths",
    "evidence_required",
    "return_contract",
    "touched_paths",
    "commands_run",
    "checks",
    "subject_paths",
    "summary",
    "observed_result",
}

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


@dataclass(frozen=True)
class GraphNode:
    id: str
    record_id: str | None
    type: str
    label: str
    status: str | None
    valid: bool
    findings: list[str]
    metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    kind: str
    label: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WorkflowGraph:
    root: str
    valid: bool
    view: str
    counts: dict[str, int]
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    findings: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "valid": self.valid,
            "view": self.view,
            "counts": dict(sorted(self.counts.items())),
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
            "findings": self.findings,
        }


def build_workflow_graph(report: ValidationReport, view: str = "readiness") -> WorkflowGraph:
    if view != "readiness":
        raise ValueError("only the readiness view is implemented")

    findings_by_record = _findings_by_record(report.findings)
    review_plan = {gate["id"]: gate for gate in report.review_plan()}
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []
    edge_keys: set[tuple[str, str, str]] = set()
    record_node_ids: dict[str, str] = {}
    missing_node_ids: dict[tuple[str, str], str] = {}
    used_node_ids: set[str] = set()

    for record_type in sorted(report.records, key=lambda item: NODE_TYPE_ORDER.get(item, 99)):
        for index, record in enumerate(sorted(report.records[record_type], key=_record_sort_key)):
            raw_id = str(record.get("id") or f"anonymous_{record_type}_{index + 1}")
            node_id = _unique_node_id(raw_id, used_node_ids)
            used_node_ids.add(node_id)
            record_node_ids.setdefault(raw_id, node_id)
            record_findings = findings_by_record.get(raw_id, [])
            metadata = _safe_metadata(record)
            if record_type == "review_gate":
                metadata.update(_safe_metadata(review_plan.get(raw_id, {})))
            nodes.append(
                GraphNode(
                    id=node_id,
                    record_id=raw_id,
                    type=record_type,
                    label=_record_label(record_type, record, record_findings),
                    status=_record_status(record),
                    valid=not any(finding.severity == "error" for finding in record_findings),
                    findings=sorted({finding.rule_id for finding in record_findings}),
                    metadata=metadata,
                )
            )

    def ensure_missing(reference_id: str, expected_type: str) -> str:
        key = (expected_type, reference_id)
        existing = missing_node_ids.get(key)
        if existing:
            return existing
        node_id = _unique_node_id(f"missing_{expected_type}_{reference_id}", used_node_ids)
        used_node_ids.add(node_id)
        missing_node_ids[key] = node_id
        nodes.append(
            GraphNode(
                id=node_id,
                record_id=reference_id,
                type="missing",
                label=f"missing {expected_type}: {_compact(reference_id, 60)}",
                status="missing",
                valid=False,
                findings=[],
                metadata={"expected_type": expected_type},
            )
        )
        return node_id

    def resolve(reference_id: Any, expected_type: str) -> str | None:
        if reference_id is None:
            return None
        raw = str(reference_id)
        return record_node_ids.get(raw) or ensure_missing(raw, expected_type)

    def add_edge(source_ref: Any, target_ref: Any, kind: str, source_type: str, target_type: str) -> None:
        source = resolve(source_ref, source_type)
        target = resolve(target_ref, target_type)
        if not source or not target:
            return
        key = (source, target, kind)
        if key in edge_keys:
            return
        edge_keys.add(key)
        edges.append(GraphEdge(source=source, target=target, kind=kind, label=kind.replace("_", " ")))

    for task in report.records.get("task", []):
        task_id = task.get("id")
        for dep_id in _as_list(task.get("depends_on")):
            add_edge(dep_id, task_id, "depends_on", "task", "task")
        for gate_id in _as_list(task.get("review_gate_ids")):
            add_edge(task_id, gate_id, "review_gate", "task", "review_gate")
        if task.get("current_resume_id"):
            add_edge(task_id, task.get("current_resume_id"), "current_resume", "task", "return_resume")

    for event in report.records.get("event", []):
        if event.get("task_id"):
            add_edge(event.get("task_id"), event.get("id"), "task_event", "task", "event")

    for artifact in report.records.get("artifact", []):
        if artifact.get("task_id"):
            add_edge(artifact.get("task_id"), artifact.get("id"), "task_artifact", "task", "artifact")
        if artifact.get("produced_by_event_id"):
            add_edge(artifact.get("produced_by_event_id"), artifact.get("id"), "produced", "event", "artifact")

    for handoff in report.records.get("handoff", []):
        if handoff.get("task_id"):
            add_edge(handoff.get("id"), handoff.get("task_id"), "handoff_for", "handoff", "task")

    for resume in report.records.get("return_resume", []):
        if resume.get("task_id"):
            add_edge(resume.get("task_id"), resume.get("id"), "return_resume", "task", "return_resume")
        if resume.get("handoff_id"):
            add_edge(resume.get("handoff_id"), resume.get("id"), "handoff_return", "handoff", "return_resume")
        if resume.get("last_seen_event_id"):
            add_edge(resume.get("last_seen_event_id"), resume.get("id"), "last_seen", "event", "return_resume")

    for gate in report.records.get("review_gate", []):
        if gate.get("task_id"):
            add_edge(gate.get("task_id"), gate.get("id"), "review_gate", "task", "review_gate")
        for evidence_id in _as_list(gate.get("evidence")):
            add_edge(evidence_id, gate.get("id"), "evidence_for", "artifact", "review_gate")
        plan = review_plan.get(gate.get("id"), {})
        for missing in _as_list(plan.get("missing_evidence")):
            add_edge(missing, gate.get("id"), "missing_evidence", "evidence", "review_gate")

    for claim in report.records.get("ownership_claim", []):
        if claim.get("task_id"):
            add_edge(claim.get("id"), claim.get("task_id"), "ownership_for", "ownership_claim", "task")

    for boundary in report.records.get("privacy_boundary", []):
        if boundary.get("task_id"):
            add_edge(boundary.get("id"), boundary.get("task_id"), "privacy_for", "privacy_boundary", "task")

    for candidate in report.records.get("memory_candidate", []):
        if candidate.get("task_id"):
            add_edge(candidate.get("task_id"), candidate.get("id"), "memory_candidate", "task", "memory_candidate")

    return WorkflowGraph(
        root=report.root,
        valid=report.valid,
        view=view,
        counts=report.counts,
        nodes=sorted(nodes, key=_node_sort_key),
        edges=sorted(edges, key=lambda edge: (edge.source, edge.kind, edge.target)),
        findings=[_finding_to_dict(finding) for finding in report.findings],
    )


def graph_to_dict(graph: WorkflowGraph) -> dict[str, Any]:
    return graph.to_dict()


def render_json(graph: WorkflowGraph) -> str:
    return json.dumps(graph.to_dict(), indent=2, sort_keys=True)


def render_mermaid(graph: WorkflowGraph) -> str:
    lines = [
        "flowchart LR",
        f"  %% root: {_mermaid_comment(graph.root)}",
        f"  %% status: {'PASS' if graph.valid else 'FAIL'}",
    ]
    symbol_by_node = {node.id: f"n{index}" for index, node in enumerate(graph.nodes)}
    for node in graph.nodes:
        symbol = symbol_by_node[node.id]
        label = _mermaid_node_label(node)
        lines.append(f"  {symbol}[{json.dumps(label)}]")
    for edge in graph.edges:
        source = symbol_by_node.get(edge.source)
        target = symbol_by_node.get(edge.target)
        if not source or not target:
            continue
        lines.append(f"  {source} -->|{_mermaid_edge_label(edge.label)}| {target}")

    if graph.findings:
        lines.append("  subgraph validation_findings[Validation findings]")
        for index, finding in enumerate(graph.findings):
            symbol = f"f{index}"
            label = f"{finding['rule_id']} {finding['severity']}"
            if finding.get("record_id"):
                label += f"\\n{finding['record_id']}"
            label += f"\\n{_compact(str(finding.get('message', '')), 80)}"
            lines.append(f"    {symbol}[{json.dumps(label)}]")
            lines.append(f"    class {symbol} error")
        lines.append("  end")

    lines.extend(
        [
            "  classDef pass fill:#e8f5e9,stroke:#2e7d32,color:#111111",
            "  classDef error fill:#ffebee,stroke:#c62828,color:#111111",
            "  classDef missing fill:#fff3e0,stroke:#ef6c00,color:#111111,stroke-dasharray: 5 5",
        ]
    )
    for node in graph.nodes:
        class_name = "missing" if node.type == "missing" else "pass" if node.valid else "error"
        lines.append(f"  class {symbol_by_node[node.id]} {class_name}")
    return "\n".join(lines) + "\n"


def render_svg(graph: WorkflowGraph) -> str:
    positions = _svg_positions(graph.nodes)
    width = max((position[0] for position in positions.values()), default=160) + 160
    height = max((position[1] for position in positions.values()), default=160) + 160
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">',
        f"  <title>{escape('Agentic SDLC readiness graph: ' + ('PASS' if graph.valid else 'FAIL'))}</title>",
        "  <defs>",
        '    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
        '      <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />',
        "    </marker>",
        "  </defs>",
        '  <rect width="100%" height="100%" fill="#f8fafc" />',
        f'  <text x="32" y="38" font-family="Arial, sans-serif" font-size="22" font-weight="700" fill="#0f172a">{escape("PASS" if graph.valid else "FAIL")}</text>',
        f'  <text x="32" y="62" font-family="Arial, sans-serif" font-size="12" fill="#475569">{escape(_compact(graph.root, 80))}</text>',
    ]
    if graph.findings:
        rules = ", ".join(sorted({finding["rule_id"] for finding in graph.findings}))
        lines.append(
            f'  <text x="32" y="84" font-family="Arial, sans-serif" font-size="12" font-weight="700" fill="#b91c1c">{escape(rules)}</text>'
        )

    for edge in graph.edges:
        start = positions.get(edge.source)
        end = positions.get(edge.target)
        if not start or not end:
            continue
        x1, y1 = start
        x2, y2 = end
        mid_x = (x1 + x2) / 2
        lines.append(
            '  <path '
            f'd="M {x1:.1f} {y1:.1f} C {mid_x:.1f} {y1:.1f}, {mid_x:.1f} {y2:.1f}, {x2:.1f} {y2:.1f}" '
            'fill="none" stroke="#94a3b8" stroke-width="1.6" marker-end="url(#arrow)" opacity="0.72" />'
        )

    for index, node in enumerate(graph.nodes):
        x, y = positions[node.id]
        lines.extend(_svg_node(node, index, x, y))

    legend_y = height - 44
    lines.extend(
        [
            f'  <rect x="32" y="{legend_y - 14}" width="12" height="12" fill="#e8f5e9" stroke="#2e7d32" />',
            f'  <text x="50" y="{legend_y - 4}" font-family="Arial, sans-serif" font-size="11" fill="#334155">valid</text>',
            f'  <rect x="98" y="{legend_y - 14}" width="12" height="12" fill="#ffebee" stroke="#c62828" />',
            f'  <text x="116" y="{legend_y - 4}" font-family="Arial, sans-serif" font-size="11" fill="#334155">error</text>',
            f'  <circle cx="176" cy="{legend_y - 8}" r="6" fill="#eef2ff" stroke="#4f46e5" />',
            f'  <text x="190" y="{legend_y - 4}" font-family="Arial, sans-serif" font-size="11" fill="#334155">event</text>',
            f'  <polygon points="252,{legend_y - 14} 264,{legend_y - 8} 252,{legend_y - 2} 240,{legend_y - 8}" fill="#fef9c3" stroke="#a16207" />',
            f'  <text x="272" y="{legend_y - 4}" font-family="Arial, sans-serif" font-size="11" fill="#334155">gate</text>',
        ]
    )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def _findings_by_record(findings: Iterable[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.record_id:
            grouped.setdefault(finding.record_id, []).append(finding)
    return grouped


def _record_sort_key(record: dict[str, Any]) -> tuple[str, str]:
    return (str(record.get("id", "")), str(record.get("_source_file", "")))


def _node_sort_key(node: GraphNode) -> tuple[int, str]:
    return (NODE_TYPE_ORDER.get(node.type, 99), node.id)


def _unique_node_id(raw_id: str, used: set[str]) -> str:
    base = _safe_graph_id(raw_id)
    candidate = base
    index = 2
    while candidate in used:
        candidate = f"{base}_{index}"
        index += 1
    return candidate


def _safe_graph_id(raw_id: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_]+", "_", raw_id).strip("_")
    return value or "node"


def _record_status(record: dict[str, Any]) -> str | None:
    for field in ("status", "event_type", "artifact_kind", "gate_type"):
        value = record.get(field)
        if value:
            return str(value)
    return None


def _record_label(record_type: str, record: dict[str, Any], findings: list[Finding]) -> str:
    record_id = str(record.get("id") or "anonymous")
    detail = ""
    if record_type == "task":
        detail = str(record.get("title") or record.get("status") or "")
    elif record_type == "event":
        sequence = record.get("sequence")
        event_type = record.get("event_type", "")
        detail = f"#{sequence} {event_type}" if sequence is not None else str(event_type)
    elif record_type == "artifact":
        detail = " ".join(str(record.get(field, "")) for field in ("artifact_kind", "status")).strip()
    elif record_type == "review_gate":
        detail = " ".join(str(record.get(field, "")) for field in ("gate_type", "status")).strip()
    elif record_type == "handoff":
        detail = str(record.get("objective") or "handoff")
    elif record_type == "return_resume":
        detail = str(record.get("next_safe_action") or "return/resume")
    elif record_type == "ownership_claim":
        detail = str(record.get("owner") or "ownership")
    elif record_type == "memory_candidate":
        detail = str(record.get("summary") or record.get("title") or "memory candidate")
    elif record_type == "privacy_boundary":
        detail = str(record.get("scope") or "privacy boundary")

    parts = [record_type, record_id]
    if detail:
        parts.append(_compact(_redact_text(detail), 80))
    if findings:
        parts.append("ERROR " + ", ".join(sorted({finding.rule_id for finding in findings})))
    return "\n".join(parts)


def _safe_metadata(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: _redact_value(value)
        for key, value in sorted(record.items())
        if key in SAFE_METADATA_FIELDS and value not in (None, "", [])
    }


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact_value(item) for key, item in sorted(value.items())}
    return value


def _redact_text(text: str) -> str:
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[redacted-secret]", redacted)
    for pattern in PRIVATE_PATH_PATTERNS:
        redacted = pattern.sub("[redacted-private-path]", redacted)
    return redacted


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "message": _redact_text(finding.message),
        "record_id": finding.record_id,
        "path": _redact_text(finding.path) if finding.path else None,
        "hint": _redact_text(finding.hint) if finding.hint else None,
    }


def _mermaid_node_label(node: GraphNode) -> str:
    return _redact_text(node.label)


def _mermaid_edge_label(label: str) -> str:
    value = re.sub(r"[^A-Za-z0-9 _-]+", "", label).strip()
    return value or "link"


def _mermaid_comment(value: str) -> str:
    return value.replace("\n", " ").replace("\r", " ").replace("--", "-")


def _compact(value: str, limit: int) -> str:
    cleaned = " ".join(value.replace("\n", " ").replace("\r", " ").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 3)].rstrip() + "..."


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _svg_positions(nodes: list[GraphNode]) -> dict[str, tuple[float, float]]:
    lanes = {
        "handoff": 140,
        "ownership_claim": 140,
        "privacy_boundary": 140,
        "task": 340,
        "event": 540,
        "return_resume": 740,
        "artifact": 740,
        "missing": 740,
        "review_gate": 940,
        "memory_candidate": 1140,
    }
    grouped: dict[str, list[GraphNode]] = {}
    for node in nodes:
        grouped.setdefault(node.type, []).append(node)

    positions: dict[str, tuple[float, float]] = {}
    base_y = 140
    gap_y = 110
    for node_type in sorted(grouped, key=lambda item: (lanes.get(item, 1240), NODE_TYPE_ORDER.get(item, 99))):
        group = sorted(grouped[node_type], key=lambda node: node.id)
        x = lanes.get(node_type, 1240)
        for index, node in enumerate(group):
            positions[node.id] = (float(x), float(base_y + index * gap_y))
    return positions


def _svg_node(node: GraphNode, index: int, x: float, y: float) -> list[str]:
    style = _svg_style(node)
    code = escape(_svg_node_code(node, index))
    title = escape(_compact(node.label.replace("\n", " | "), 240))
    if node.findings:
        title += escape(" | " + ", ".join(node.findings))
    text_fill = "#111827"
    lines = [f"  <g>", f"    <title>{title}</title>"]
    if node.type == "event":
        lines.append(
            f'    <circle cx="{x:.1f}" cy="{y:.1f}" r="30" fill="{style["fill"]}" stroke="{style["stroke"]}" stroke-width="{style["stroke_width"]}"{style["dash"]} />'
        )
    elif node.type == "review_gate":
        points = f"{x:.1f},{y - 36:.1f} {x + 42:.1f},{y:.1f} {x:.1f},{y + 36:.1f} {x - 42:.1f},{y:.1f}"
        lines.append(
            f'    <polygon points="{points}" fill="{style["fill"]}" stroke="{style["stroke"]}" stroke-width="{style["stroke_width"]}"{style["dash"]} />'
        )
    elif node.type == "artifact":
        lines.append(
            f'    <ellipse cx="{x:.1f}" cy="{y:.1f}" rx="46" ry="30" fill="{style["fill"]}" stroke="{style["stroke"]}" stroke-width="{style["stroke_width"]}"{style["dash"]} />'
        )
    elif node.type == "missing":
        points = _svg_octagon_points(x, y, 38)
        lines.append(
            f'    <polygon points="{points}" fill="{style["fill"]}" stroke="{style["stroke"]}" stroke-width="{style["stroke_width"]}"{style["dash"]} />'
        )
    else:
        lines.append(
            f'    <rect x="{x - 48:.1f}" y="{y - 30:.1f}" width="96" height="60" rx="6" fill="{style["fill"]}" stroke="{style["stroke"]}" stroke-width="{style["stroke_width"]}"{style["dash"]} />'
        )
    lines.append(
        f'    <text x="{x:.1f}" y="{y + 5:.1f}" text-anchor="middle" font-family="Arial, sans-serif" font-size="15" font-weight="700" fill="{text_fill}">{code}</text>'
    )
    if node.findings:
        rule = escape(",".join(node.findings))
        lines.append(
            f'    <text x="{x:.1f}" y="{y + 48:.1f}" text-anchor="middle" font-family="Arial, sans-serif" font-size="10" font-weight="700" fill="#b91c1c">{rule}</text>'
        )
    lines.append("  </g>")
    return lines


def _svg_style(node: GraphNode) -> dict[str, str]:
    if node.type == "missing":
        return {"fill": "#fff7ed", "stroke": "#ea580c", "stroke_width": "2.2", "dash": ' stroke-dasharray="5 4"'}
    if not node.valid:
        return {"fill": "#fee2e2", "stroke": "#dc2626", "stroke_width": "2.4", "dash": ""}
    if node.type == "event":
        return {"fill": "#eef2ff", "stroke": "#4f46e5", "stroke_width": "2", "dash": ""}
    if node.type == "review_gate":
        return {"fill": "#fef9c3", "stroke": "#a16207", "stroke_width": "2", "dash": ""}
    if node.type == "artifact":
        return {"fill": "#ecfeff", "stroke": "#0891b2", "stroke_width": "2", "dash": ""}
    return {"fill": "#e8f5e9", "stroke": "#2e7d32", "stroke_width": "2", "dash": ""}


def _svg_node_code(node: GraphNode, index: int) -> str:
    if node.type == "event":
        sequence = node.metadata.get("sequence")
        return f"E{sequence}" if sequence is not None else "E"
    codes = {
        "task": "T",
        "handoff": "H",
        "return_resume": "R",
        "review_gate": "G",
        "artifact": "A",
        "ownership_claim": "O",
        "privacy_boundary": "P",
        "memory_candidate": "M",
        "missing": "?",
    }
    return codes.get(node.type, f"N{index}")


def _svg_octagon_points(x: float, y: float, radius: float) -> str:
    inset = radius * 0.42
    points = [
        (x - inset, y - radius),
        (x + inset, y - radius),
        (x + radius, y - inset),
        (x + radius, y + inset),
        (x + inset, y + radius),
        (x - inset, y + radius),
        (x - radius, y + inset),
        (x - radius, y - inset),
    ]
    return " ".join(f"{px:.1f},{py:.1f}" for px, py in points)
