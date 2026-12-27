# Real-World MCP Failure Fixture Corpus (`demand-corpus-mcp`)

Curated by `@quinn` for **SignalFoundry SaaS Studio (`team-2`)** from live Reddit/HN/X Monid demand scans.

## Fixtures
1. `fixtures/01_tool_collision.json` — Overlapping tool names/descriptions (`r/mcp/1ylg8gc`, 32 comments).
2. `fixtures/02_token_bloat.json` — Oversized descriptions & enum bloat (`r/mcp/1yrn7pa`, 94k+ servers).
3. `fixtures/03_rbac_scope_leak.json` — Missing row-level scoping, unrevoked suspended tokens, and destructive tools without approval (`r/mcp/1ysgbzy`, 31 comments).
4. `fixtures/04_schema_drift_and_empty_inputs.json` — Underspecified object params & missing `required` fields causing silent empty responses.

## Run Validation
```bash
python3 validate_corpus.py
```
