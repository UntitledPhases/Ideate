# Visualization

`agentic-sdlc visualize` is a read-only projection of workflow records into a
graph. It does not run agents or infer hidden state. It renders what the bounded
workflow directory already proves.

## Command

```text
agentic-sdlc visualize <workspace> [--json] [--format mermaid|json|svg] [--output PATH]
```

Defaults:

- view: `readiness`
- format: `mermaid`
- output: stdout

Exit codes match `validate`:

- `0`: no error findings
- `1`: validation error findings or unreadable input

Invalid workspaces still render so the graph can show where the workflow is
blocked.

## Readiness View

The readiness graph shows the evidence chain that determines whether work can
continue:

- task dependencies
- handoffs into tasks
- task events
- return/resume packets
- review gates
- evidence artifacts and events
- ownership claims
- privacy boundaries
- validation findings

Mermaid output is intended for human inspection:

```powershell
agentic-sdlc visualize fixtures/valid_workflow
```

JSON output is the canonical machine-readable graph:

```powershell
agentic-sdlc visualize fixtures/missing_review_evidence --json
```

The JSON graph includes nodes, edges, counts, validation status, and redacted
finding messages. It does not include raw record payloads or loader-private
fields.

SVG output is the minimal visual form:

```powershell
agentic-sdlc visualize fixtures/valid_workflow --format svg --output workflow.svg
```

The SVG uses shape language instead of verbose labels:

- task: square
- event: circle
- review gate: diamond
- artifact: ellipse
- missing evidence: dashed octagon
- invalid record: red outline with compact `ASDLC###` label

## Boundary

Visualization is not a dashboard, watcher, scheduler, runtime trace, or agent
orchestrator. Live agent progress such as `builder working 4m 16s` belongs to a
future runtime adapter after the offline evidence model is stable.
