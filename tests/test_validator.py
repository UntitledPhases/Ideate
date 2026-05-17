from __future__ import annotations

from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agentic_sdlc.validator import validate_workspace


class ValidatorFixtureTests(unittest.TestCase):
    def assert_rule(self, fixture: str, rule_id: str) -> None:
        report = validate_workspace(ROOT / "fixtures" / fixture)
        self.assertFalse(report.valid, fixture)
        self.assertIn(rule_id, {finding.rule_id for finding in report.findings})

    def test_valid_workflow_passes(self) -> None:
        report = validate_workspace(ROOT / "fixtures" / "valid_workflow")
        self.assertTrue(report.valid, report.findings)

    def test_stale_resume_fails(self) -> None:
        self.assert_rule("stale_resume", "ASDLC004")

    def test_bad_handoff_fails(self) -> None:
        self.assert_rule("bad_handoff", "ASDLC005")

    def test_failed_backward_pass_fails(self) -> None:
        self.assert_rule("failed_backward_pass", "ASDLC006")

    def test_ownership_conflict_fails(self) -> None:
        self.assert_rule("ownership_conflict", "ASDLC007")

    def test_privacy_violation_fails(self) -> None:
        self.assert_rule("privacy_violation", "ASDLC008")

    def test_skipped_required_test_fails(self) -> None:
        self.assert_rule("skipped_required_test", "ASDLC009")

    def test_missing_review_evidence_fails(self) -> None:
        self.assert_rule("missing_review_evidence", "ASDLC010")

    def test_fixture_expectations_match(self) -> None:
        for fixture in (ROOT / "fixtures").iterdir():
            if not fixture.is_dir():
                continue
            expected = json.loads((fixture / "expected.json").read_text(encoding="utf-8"))
            report = validate_workspace(fixture)
            self.assertEqual(expected["valid"], report.valid, fixture.name)
            actual_rules = {finding.rule_id for finding in report.findings}
            self.assertTrue(set(expected["expected_rules"]).issubset(actual_rules), fixture.name)

    def test_schema_files_are_valid_json(self) -> None:
        for schema in (ROOT / "schemas").glob("*.schema.json"):
            with self.subTest(schema=schema.name):
                json.loads(schema.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
