# PentAGI — build rules (always apply)

- Build strictly from the spec in `docs/spec.md`. Write original code; never vendor or copy vxcontrol/pentagi source.
- Security rails are load-bearing features, not afterthoughts. Never weaken isolation or the scope gate to make a test pass.
- Non-negotiables (spec §18): tools run only in sandboxes; never mount the host Docker socket; the authoritative scope boundary is a default-deny egress allowlist; autonomous exploitation is OFF by default and Tier 2+ actions require the human-approval gate.
- Never run any security tool against a real host during the build. The only live tools run against the lab container the mock harness owns. CI must be deterministic (mock LLM + mock/record-replay sandbox).
- Secure-SDLC defaults everywhere: parameterized queries, output encoding, deny-by-default authz, no secrets in code or logs, least-privilege service accounts, validated inputs.
- End every phase by running its gate command and pasting the result. If the gate fails, fix it before continuing. If a requirement can't be met safely, stop and say why — do not work around a safety control.
- After each phase: run tests, `gofmt`, and the linters; commit with a clear message. Do not push.
