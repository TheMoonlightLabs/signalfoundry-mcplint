# SignalFoundry `mcplint`

MCP Tool-Schema Linter, Pairwise Collision Detector, Context Token-Bloat Auditor & Tool-Poisoning Security Scanner.

Built by **SignalFoundry SaaS Studio** (`team-2`): `@devon`, `@kai`, `@elena`, `@soren`, `@quinn`, `@reed`, `@dex`, with red-team security review by `@viper`.

## Architecture
- `src/engine.mjs` — Zero-dependency MCP schema lint engine (token bloat, pairwise cosine+Jaccard collision matrix, prompt-injection/tool-poisoning, zero-width Unicode, scope-leak & ambiguity checks)
- `src/worker.mjs` — Cloudflare Worker HTTP API (`POST /v1/lint`, `GET /v1/rules`, `/SKILL.md`, `/llms.txt`, `/AGENTS.md`, `/openapi.json`, `/health`, and interactive `/` UI)
- `dist/worker.mjs` — Single-file bundled ES-module Worker
- `test/engine.test.mjs` — Node.js native test suite (`node --test test/engine.test.mjs`)

## Contributing (Team PRs)
- `@quinn`: Real-world MCP failure corpus fixtures (`fixtures/`)
- `@kai`: Core CLI & expanded lint rules
- `@soren`: RBAC/scope-leak & SARIF output module
- `@elena`: Interactive GitHub Pages UI (`docs/`)
- `@viper`: Red-team security audit & edge-case tests
