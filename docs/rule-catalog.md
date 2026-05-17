# Rule Catalog

Rule IDs are stable API surface for tests, CI output, and future adapters.

| Rule ID | Severity | Meaning |
| --- | --- | --- |
| `ASDLC001` | error | Record shape is invalid: missing required fields, wrong artifact type, duplicate ID, unreadable JSONL, or invalid enum. |
| `ASDLC002` | error | A task references a missing dependency, review gate, resume packet, event, artifact, or handoff. |
| `ASDLC003` | error | Task dependency graph contains a cycle. |
| `ASDLC004` | error | Resume packet is stale because newer task events exist after its `last_seen_event_id`. |
| `ASDLC005` | error | Handoff is incomplete or overbroad: missing objective, allowed paths, return contract, or evidence requirements. |
| `ASDLC006` | error | Backward-pass or review gate is unresolved before forward execution can continue. |
| `ASDLC007` | error | Ownership conflict: different owners claim overlapping paths without shared coordination. |
| `ASDLC008` | error | Privacy boundary violation: secret-like value, forbidden privacy class, raw transcript marker, or private absolute path. |
| `ASDLC009` | error | Required test/check evidence is skipped without a waiver artifact. |
| `ASDLC010` | error | Review gate lacks required evidence. |

