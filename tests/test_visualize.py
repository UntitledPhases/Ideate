from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agentic_sdlc.cli import main
from agentic_sdlc.validator import validate_workspace
from agentic_sdlc.visualize import build_workflow_graph, render_json, render_mermaid, render_svg


class VisualizationTests(unittest.TestCase):
    def test_valid_workflow_graph_contains_evidence_chain(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "valid_workflow")
        graph = build_workflow_graph(report)
        data = graph.to_dict()

        node_ids = {node["id"] for node in data["nodes"]}
        self.assertIn("task_valid_build", node_ids)
        self.assertIn("gate_valid_tests", node_ids)
        self.assertIn("artifact_tests_passed", node_ids)

        edges = {(edge["source"], edge["target"], edge["kind"]) for edge in data["edges"]}
        self.assertIn(("task_valid_build", "gate_valid_tests", "review_gate"), edges)
        self.assertIn(("artifact_tests_passed", "gate_valid_tests", "evidence_for"), edges)
        self.assertTrue(data["valid"])

    def test_missing_review_evidence_graph_exposes_rule_and_missing_node(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "missing_review_evidence")
        graph = build_workflow_graph(report)
        data = graph.to_dict()

        self.assertFalse(data["valid"])
        self.assertIn("ASDLC010", {finding["rule_id"] for finding in data["findings"]})
        gate = next(node for node in data["nodes"] if node["id"] == "gate_missing_evidence")
        self.assertIn("ASDLC010", gate["findings"])
        missing_nodes = [node for node in data["nodes"] if node["type"] == "missing"]
        self.assertTrue(any(node["record_id"] == "test_result" for node in missing_nodes))

    def test_json_output_is_deterministic_and_excludes_loader_private_fields(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "valid_workflow")
        graph = build_workflow_graph(report)
        first = render_json(graph)
        second = render_json(graph)

        self.assertEqual(first, second)
        parsed = json.loads(first)
        self.assertNotIn("_source_file", first)
        self.assertNotIn("_expected_type", first)
        self.assertEqual(parsed["view"], "readiness")

    def test_mermaid_output_contains_validation_state(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "missing_review_evidence")
        graph = build_workflow_graph(report)
        output = render_mermaid(graph)

        self.assertIn("flowchart LR", output)
        self.assertIn("status: FAIL", output)
        self.assertIn("ASDLC010", output)
        self.assertIn("Validation findings", output)

    def test_svg_output_uses_shapes_and_minimal_labels(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "missing_review_evidence")
        graph = build_workflow_graph(report)
        output = render_svg(graph)

        self.assertIn("<svg", output)
        self.assertIn("<rect", output)
        self.assertIn("<polygon", output)
        self.assertIn("ASDLC010", output)
        self.assertIn(">T<", output)
        self.assertIn(">G<", output)

    def test_cli_visualize_json_uses_validation_exit_code(self) -> None:
        buffer = StringIO()
        with redirect_stdout(buffer):
            exit_code = main(["visualize", str(ROOT / "fixtures" / "missing_review_evidence"), "--json"])

        self.assertEqual(exit_code, 1)
        parsed = json.loads(buffer.getvalue())
        self.assertFalse(parsed["valid"])
        self.assertIn("ASDLC010", {finding["rule_id"] for finding in parsed["findings"]})

    def test_cli_visualize_output_file_writes_without_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output_path = Path(tmp) / "workflow.svg"
            buffer = StringIO()
            with redirect_stdout(buffer):
                exit_code = main(
                    [
                        "visualize",
                        str(ROOT / "fixtures" / "valid_workflow"),
                        "--format",
                        "svg",
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(exit_code, 0)
            self.assertEqual(buffer.getvalue(), "")
            self.assertIn("<svg", output_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
