# 0003. OpenAI-compatible adapter on the standard library, with streamed replies and strict endpoint rules
- Status: Accepted
- Date: 2026-12-12
- Deciders: project owner

## Context
Spec §9 requires one provider-agnostic interface between agents and models, with a first adapter for any OpenAI-compatible endpoint, streaming, and tool calls. Keys are sensitive, model output is untrusted input, and an endpoint that is wrong or hostile must not be able to hang the server or exhaust its memory. Phase 2 gates on one agent that chats and calls one tool.

## Decision
- **Standard library, no vendor SDK.** The adapter uses `net/http` and `encoding/json`. The wire format is small and fixed, so no new dependency needs vetting.
- **Streaming through a callback.** `Provider.Complete` takes `Options{Model, OnText}`. `OnText` receives each text fragment as it arrives, and the full reply still comes back in `Response`. Tool-call fragments are assembled by index and are not streamed.
- **Endpoint rules** (`llm.ParseEndpoint`, also used by config): https only, or http to a loopback address for a model server on this machine. Credentials, a query and a fragment are refused, because a query would be spliced in front of `/chat/completions`. Errors never echo the URL.
- **Timeout required.** `NewOpenAI` refuses a client without a timeout, so a server that trickles bytes cannot hold a call open.
- **Secrets are redacted.** The key is `llm.Secret`, which prints as `[redacted]` through `%v`, `%+v`, `%#v` and `log/slog`.
- **No redirects.** The client is copied with `CheckRedirect` set to `http.ErrUseLastResponse`, so a 3xx is an error rather than a followed hop.
- **Errors carry no bodies or keys.** A non-200 status returns the status code only, because a provider body may echo request data. A stream error object and an unknown finish reason are reported without the provider's text.
- **Bounded replies.** The stream is capped at 8 MiB. A reply cut short has no finish reason and fails as "stream ended before the reply finished".
- **Tool calls are validated.** A call must name a tool the caller offered, and its arguments must be a JSON object. Empty arguments become `{}`, and a missing id is generated. A `stop` finish on a reply with calls is read as `tool_calls`. Any other mismatch between the finish reason and the calls is an error.
- **Per-role models.** `LLM_MODEL` is the default. `LLM_MODEL_<ROLE>` overrides it for a role, using the role names in spec §5. The adapter takes the model per call, so roles can differ without a second adapter.
- **Optional at startup.** With no `LLM_SERVER_URL` the server starts with no model configured. Once a URL is set, the key and default model are required, and `LLM_SERVER_API_TYPE` must be `openai`.

## Options considered
| Option | Pros | Cons |
|---|---|---|
| A. A vendor SDK per provider | Less protocol code | A new dependency per vendor to vet and keep current; a second wire format to trust |
| B. Standard library, one adapter (chosen) | No dependency; the wire format is in one file | We maintain the SSE parser and the tool-call mapping |
| C. Non-streaming replies only | Simpler parser | Spec §9 requires streaming; a long reply shows nothing until it ends |

## Consequences
- Positive: one path through the wire format, with tests for ordering, fragmented tool calls, truncation, malformed input, the size cap, redirects and status-only errors.
- Negative: nothing uses the adapter in production yet. Phase 4 builds the agent loop and wires the settings into the container. `docker-compose.yml` does not pass `LLM_*` to the backend, so the server does not read them yet.
- Gap: `HTTP_CLIENT_TIMEOUT` is not read yet. The caller supplies a client with a timeout, and wiring the setting belongs to Phase 4.
- Gap: usage and cost (spec §9) are not returned yet.
- Gap: the fallback provider (`LLM_FALLBACK_PROVIDER`, spec §18) is deferred. Only `openai` is accepted for `LLM_SERVER_API_TYPE`.
- Gap: local-only mode (spec §9) is not enforced yet. Until it exists, treat the configured provider as a third-party data processor under NRB and data-protection review, because target data goes to whatever https host is configured.
- Gap: tool calls are matched by index, as OpenAI sends them. A server that reuses one index for parallel calls is not supported.
- Gap: `OnText` fragments reach the caller before the reply is validated. The Phase 4 UI must treat them as provisional and encode them on output.
