# PentAGI — build rules (always apply)

- Build strictly from the spec in `docs/spec.md`. Write original code; never vendor or copy vxcontrol/pentagi source.
- Security rails are load-bearing features, not afterthoughts. Never weaken isolation or the scope gate to make a test pass.
- Non-negotiables (spec §18): tools run only in sandboxes; never mount the host Docker socket; the authoritative scope boundary is a default-deny egress allowlist; autonomous exploitation is OFF by default and Tier 2+ actions require the human-approval gate.
- Never run any security tool against a real host during the build. The only live tools run against the lab container the mock harness owns. CI must be deterministic (mock LLM + mock/record-replay sandbox).
- Secure-SDLC defaults everywhere: parameterized queries, output encoding, deny-by-default authz, no secrets in code or logs, least-privilege service accounts, validated inputs.
- End every phase by running its gate command and pasting the result. If the gate fails, fix it before continuing. If a requirement can't be met safely, stop and say why — do not work around a safety control.
- After each phase: run tests, `gofmt`, and the linters; commit with a clear message. Do not push.

## Key decisions
- [0001 Least-privilege database roles](docs/adr/0001-least-privilege-database-roles.md): the server runs as `pentagi_app`; migrations run as the owner; the audit trail is append-only for the server.
- [0002 Sign-in throttling](docs/adr/0002-sign-in-throttling.md): per-account-and-address lock, per-address cap, break-glass unlock. Known gap: behind a reverse proxy every client shares one address bucket until `TRUSTED_PROXIES` exists.
- [0003 OpenAI-compatible adapter](docs/adr/0003-openai-compatible-adapter.md): standard-library HTTP, streamed replies through a callback, https-only endpoints with loopback http allowed, no redirects, status-only errors. Not yet wired into the server; the agent loop arrives in Phase 4.
- [0005 Per-flow work volume and file tool](docs/adr/0005-flow-work-volume-and-file-tool.md): a tmpfs volume held by the flow's gateway and inherited by each command; file operations are commands; content IDs count as pins. Known gaps: no flow storage (MinIO), no `raw_ref`, directories are not deleted.
- [0004 Default-deny egress through a per-flow gateway](docs/adr/0004-egress-gateway.md): tools share the gateway's network namespace, which drops all traffic except pinned in-scope prefixes. The control plane is always denied. Known gaps: an engine on a network the backend is not on must be listed explicitly; `Allow` is not yet gated on the flow's scope (Phase 4 must do that); no egress logging yet.
