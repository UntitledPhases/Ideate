# V1 Spec

## Positioning

Agentic SDLC Control Layer is a deterministic validator for agent workflow
artifacts. It makes a file-based agent workstream resumable, reviewable,
handoff-ready, and auditable without trusting hidden chat state.

It validates state. It does not run agents.

## Core Questions

V1 answers these questions:

- Can this task resume safely?
- Is the handoff least-privilege and complete?
- Is review evidence present?
- Are skipped required checks treated as failures?
- Are parallel agents claiming overlapping files without coordination?
- Does the durable record contain secrets, raw transcripts, or private paths?
- Is a backward-pass gate unresolved before forward execution continues?

## Artifact Types

Every record uses a small common header:

- `schema_version`
- `artifact_type`
- `id`
- `created_at`
- `provenance`
- `privacy_classification`

V1 artifact types:

- `task`
- `event`
- `artifact`
- `handoff`
- `return_resume`
- `review_gate`
- `memory_candidate`
- `ownership_claim`
- `privacy_boundary`

Published schema files live in `schemas/`.

## CLI Contract

```text
agentic-sdlc validate <workspace> [--json]
agentic-sdlc status <workspace> [--json]
agentic-sdlc review-plan <workspace> [--json]
agentic-sdlc visualize <workspace> [--json] [--format mermaid|json|svg] [--output PATH]
```

All commands are offline and read-only.

Exit codes:

- `0`: no error findings
- `1`: validation error findings or unreadable input

## V1 Fixtures

- `valid_workflow`: clean end-to-end workflow.
- `stale_resume`: resume packet references an older event while newer task events exist.
- `bad_handoff`: missing objective, allowed scope, return contract, or evidence requirements.
- `failed_backward_pass`: backward-pass gate is not passed.
- `ownership_conflict`: two agents claim overlapping paths without coordination.
- `privacy_violation`: private paths, raw transcript markers, secret-like values, or forbidden privacy class.
- `skipped_required_test`: required test evidence is skipped without waiver.
- `missing_review_evidence`: review gate is passed or required but lacks evidence.

## Acceptance Criteria

V1 is acceptable when:

- `validate` passes the valid fixture.
- `validate` fails every invalid fixture with stable rule IDs.
- `status` summarizes task counts, review gates, handoff readiness, stale resumes, and ownership conflicts.
- `review-plan` explains what evidence is missing for review gates.
- `visualize` renders the workflow as deterministic JSON, Mermaid, or SVG,
  including validation state and stable `ASDLC###` findings.
- output is available as human text and JSON.
- test coverage includes positive and negative fixtures for every advertised invariant.
- no command runs agents, writes to GitHub, starts watchers, promotes memory, or scans broad folders.

## Deferred

- live Codex or Claude execution
- GitHub API writes
- MCP integration
- scheduled watchers
- dashboard UI
- live runtime progress visualization
- vector memory
- automatic durable memory promotion
- cross-device bus automation
