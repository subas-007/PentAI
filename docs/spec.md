# PentAGI — Complete Vibe-Coding Prompt (Hardened)

A complete, copy-paste prompt set for building a self-hosted autonomous multi-agent penetration-testing platform (modeled on vxcontrol/pentagi). Hand it to an AI coding assistant section by section.

> **What changed in this hardened version.** This consolidates the original spec with ten security-architecture improvements: tool risk tiers + a human-approval gate (§7), network-egress as the authoritative scope boundary (§12), a more honest untrusted-content control (§10), Rules-of-Engagement as a first-class artifact (§12), RBAC + encryption-at-rest + retention/purge (§12), a new supply-chain & build-security section (§15), executable/deterministic test gates and a global kill-switch (§18), alerting on safety-critical events (§14), and a richer report schema (§5). Sections after Observability are renumbered accordingly.

## How to use this prompt

This is a build spec written as a prompt, for recreating a PentAGI-class system (modeled on the open-source `vxcontrol/pentagi`). Paste it into an agentic coding tool (Claude Code, Cursor, etc.).

- **Start with the master prompt** (next section) to set the mission, then feed the later sections as the agent builds each layer. Don't paste all sections at once — work milestone by milestone (see *Build order*).
- **Replace, don't copy.** This describes the *shape* of the system, not PentAGI's source. Have the agent write original code; do not vendor or lift the upstream repository.
- **Authorized use only.** The product runs offensive security tooling. Every build task must carry the constraint that targets require explicit written authorization, scope is enforced, and the system refuses to act outside an approved scope. Treat this as a non-negotiable requirement, not a disclaimer.
- **Scale to taste.** The full system is large. The *Build order* section marks a minimal viable core you can ship first and the optional layers (knowledge graph, observability, analytics) you can defer.

## 1. Master prompt (paste this first)

> Build a **self-hosted, autonomous multi-agent penetration-testing platform**. A user describes a target and a goal in plain language; a team of LLM-driven agents plans the work, runs real security tools inside isolated Docker sandboxes, stores findings in long-term memory, and produces a penetration-test report. The system is provider-agnostic across LLM backends, exposes both a GraphQL and a REST API with token auth, streams agent activity live to a React UI, and is deployed entirely via Docker Compose on a single host.
>
> **Core principles to hold throughout:**
>
> 1. **Autonomy with oversight** — agents self-direct, but every action is logged, streamed, and interruptible; optional monitors can intervene on loops or excessive tool use.
> 2. **Hard isolation** — all tool execution happens in ephemeral, sandboxed containers, never on the host. Mounting the host Docker socket into agents is forbidden by default.
> 3. **Authorized testing only** — scope is explicit and enforced; the system will not act against targets outside an approved scope.
> 4. **Exploitation is gated** — autonomous enumeration is allowed within scope; autonomous exploitation and any destructive action are off by default and require explicit human approval (see §7 risk tiers).
> 5. **Provider independence** — no hard dependency on any single LLM vendor; models are configured per agent role and are swappable.
> 6. **Everything observable** — traces, metrics, logs, and LLM-call analytics are first-class.
>
> Build it in the phases given later. Write original, production-grade code with tests. Ask me before introducing any capability that could act outside an approved scope.

The sections below specify each layer. Hand them to the agent as you reach the matching phase.

## 2. Product scope & core concept

**One-sentence loop:** user states a goal → orchestrator plans → specialist agents execute security tools in sandboxes → results are remembered and summarized → a report is generated.

**Who uses it:** security engineers and red teams running authorized penetration tests, self-hosting the whole stack so no target data leaves their infrastructure.

**What it does end to end:**

- Accepts a natural-language objective scoped to an authorized target (e.g. "enumerate services and find web vulnerabilities on 10.0.0.0/24").
- Decomposes the objective into subtasks and assigns them to specialist agents.
- Runs 20+ real security tools (nmap, sqlmap, Metasploit, etc.) inside disposable Docker containers, capturing full terminal and file output.
- Searches the web and vulnerability sources to enrich findings; scrapes pages through an isolated browser.
- Persists findings in vector memory, summarizes long chains to stay within context limits, and optionally builds a knowledge graph.
- Streams every agent message, tool call, and terminal line to the UI in real time.
- Produces a final report viewable in the browser and exportable to Markdown or PDF.

**Explicitly in scope:** multi-flow management (many concurrent engagements), per-flow file storage, API access, monitoring, and multi-tenant isolation. **Out of scope for v1:** anything that weakens sandbox isolation or acts outside an approved target scope.

## 3. Mandated tech stack

Keep these fixed unless I say otherwise — they define the system's shape.

| Layer | Technology | Role |
| --- | --- | --- |
| Backend | Go | Core services, agent orchestration, tool execution |
| API | GraphQL (queries, mutations, subscriptions) + REST | Live UI data + token-auth programmatic access |
| Frontend | React + TypeScript | Single-page app for flows, chat/terminal stream, reports |
| Primary DB + memory | PostgreSQL + pgvector | Relational state and long-term vector memory |
| Knowledge graph (optional) | Neo4j via a Graphiti service | Entity/relationship graph complementing vector memory |
| Cache / queue | Redis | Task queue, transient state |
| Object storage | MinIO (S3-compatible) | Per-flow files, artifacts |
| Analytics DB | ClickHouse | Backs the Langfuse LLM-analytics layer |
| Sandboxing | Docker (ephemeral containers; dind-over-TLS worker option) | Isolated tool execution |
| Observability | OpenTelemetry, VictoriaMetrics, Jaeger, Loki, Grafana | Traces, metrics, logs, dashboards |
| LLM analytics | Langfuse | Prompt/response tracing and cost analytics |
| Deployment | Docker Compose (+ interactive installer) | One-host deploy on Linux/macOS/Windows |

Repository layout (top-level): `backend/`, `frontend/`, `observability/`, `scripts/`, `build/`, `examples/`, plus Compose files and `.env.example`. License the original work as you see fit; the reference project is MIT.

## 4. System architecture

The Go backend is the only part that talks to everything else; agents reach the target only through sandboxes, and the three optional layers attach without touching the core. A single Go backend is the hub. Everything else is a dependency it calls; agents never touch the host.

- **Layer 1 — Clients.** React SPA and programmatic API clients talk to the backend over GraphQL (incl. subscriptions for live streams) and REST (Bearer token).
- **Layer 2 — Go backend (the hub).** Hosts the agent runtime/orchestrator, the GraphQL + REST servers, WebSocket subscriptions, the tool-execution manager, the memory layer, and the provider abstraction. All agent decisions, tool dispatch, and streaming originate here.
- **Layer 3 — Core dependencies the backend owns:**
  - Core data: PostgreSQL + pgvector (relational state + vector memory), Redis (queue/transient state), MinIO (per-flow files/artifacts).
  - Execution (sandboxed): ephemeral Docker containers running 20+ security tools; a separate isolated scraper browser service. The backend dispatches commands in, captures terminal/file output, and tears containers down.
  - LLM & search (external): LLM provider endpoints and web-search/vuln APIs, reached through the backend's abstraction layer (optionally via PROXY_URL).
- **Layer 4 — Optional layers (wire to the backend, ship later):**
  - Knowledge graph: a Graphiti service over Neo4j, ingesting flow events asynchronously; complements — does not replace — pgvector memory.
  - Analytics: Langfuse (backed by ClickHouse + its own Postgres/Redis/MinIO) for LLM-call tracing and cost analytics.
  - Observability: OpenTelemetry collector → VictoriaMetrics (metrics), Jaeger (traces), Loki (logs) → Grafana dashboards.

**Deployment shape:** each layer is one or more Compose services. Core is always on; the three optional layers are separate Compose files enabled per deployment. A two-node variant runs sandboxes on a dedicated worker node via Docker-in-Docker over TLS.

## 5. The agent system

Agents are LLM-driven workers with role-specific prompts, tool sets, and model assignments. A Primary Agent (orchestrator) owns the objective, decomposes it, and delegates to specialists; conceptually they fall into Researcher (gather/enrich/remember), Developer (write/install code), and Executor (run tools in the sandbox) groups.

Each agent has a tool-call budget. Two tiers: general agents do heavy work (default 100 calls, MAX_GENERAL_AGENT_TOOL_CALLS); limited agents do narrow single-purpose work (default 20, MAX_LIMITED_AGENT_TOOL_CALLS). Each role is assigned a model by capability — strongest models to Generator/Refiner, lightweight models to Reflector/Searcher/Enricher.

| Agent | Tier | Role |
| --- | --- | --- |
| Primary Agent | General | Orchestrator — owns the goal, plans, delegates, synthesizes |
| Assistant | General | Conversational agent; can optionally drive sub-agents (ASSISTANT_USE_AGENTS) |
| Pentester | General | Runs offensive security tools against the target in the sandbox |
| Coder | General | Writes scripts/exploits/code to support the task |
| Installer | General | Installs/configures tools and dependencies in the sandbox |
| Searcher | Limited | Web/vuln search across the configured search providers |
| Enricher | Limited | Enriches findings with scraped/looked-up context |
| Memorist | Limited | Retrieves relevant items from long-term memory |
| Generator | Limited | Produces structured artifacts (e.g. subtask lists); top model |
| Refiner | Limited | Refines/revises generated artifacts; top model |
| Reporter | Limited | Assembles the final report from accumulated results |
| Adviser | Limited | Mentor that intervenes on loops/excess tool use (see below) |
| Reflector | Limited | Steps in when the LLM fails to emit tool calls after 3 tries |
| Planner | Limited | Produces a 3–7 step plan before specialists start |

**Beta behaviors (off by default):**

- **Execution Monitoring** (EXECUTION_MONITOR_ENABLED): the Adviser intervenes when an agent repeats the same tool (EXECUTION_MONITOR_SAME_TOOL_LIMIT) or exceeds a total call count (EXECUTION_MONITOR_TOTAL_TOOL_LIMIT).
- **Task Planning** (AGENT_PLANNING_STEP_ENABLED): the Planner emits 3–7 steps up front — helps smaller models stay on track.
- **Reflector:** always-on safety net for the no-tool-call failure mode.

Implement agents as a common interface (role prompt + allowed tools + model + call budget + streaming hooks) so roles are data-driven and easy to add.

### Granular role specs

Define every agent with the same contract so roles stay consistent and adding one is cheap:

- **Purpose** — the single job it exists to do.
- **System prompt** — role framing + constraints, including the authorized-scope reminder.
- **Inputs** — what it receives (objective, subtask, prior findings, retrieved memory).
- **Tools** — the exact least-privilege subset it may call.
- **Outputs** — the structured result it returns to its caller.
- **Model + budget** — assigned model tier and tool-call cap.
- **Handoff / stop** — when it returns control, and its failure/stop conditions.

**Orchestration**

- **Primary Agent** — owns the objective end to end: decompose, assign, decide done, synthesize. Tools: subtask_list, delegate-to-specialist, memorist, ask_user, report. Delegates to every specialist. Stops when the objective is met, blocked, or the user stops the flow.

**Research**

- **Searcher** — answer one specific question against the enabled search/vuln providers; return ranked, deduped results. Tools: search. Called by Primary/Pentester/Enricher.
- **Enricher** — turn raw hits or a target into usable context (scrape pages, cross-reference). Tools: scraper, search.
- **Memorist** — retrieve the most relevant prior findings for the current step. Tools: memorist, graphiti_search (when enabled).

**Development**

- **Coder** — write the scripts/exploits/parsers the task needs; return runnable code. Tools: file, coder. Hands code to Pentester/Executor to run.
- **Installer** — install and configure tools/dependencies inside the sandbox. Tools: terminal, file.

**Execution**

- **Pentester** — run offensive tooling against the in-scope target in the sandbox, read the output, choose the next probe. Tools: terminal, file, delegated search. General budget (100 calls).

**Structured output**

- **Generator** — produce schema-bound artifacts (subtask lists, plans, report sections). Strongest model.
- **Refiner** — critique and revise a Generator output until it meets the schema/quality bar. Strongest model.
- **Reporter** — assemble the final report from accumulated findings: sections, severity, evidence, remediation. Tools: memorist, file.

**Control & safety**

- **Planner (beta)** — emit a 3–7 step plan before specialists start; helps smaller models stay on track.
- **Adviser (beta)** — mentor that intervenes on loops or excess tool use; nudges back on track or escalates to the user.
- **Reflector** — recover the no-tool-call failure: after 3 prose-only replies, re-prompt to force a valid tool call.
- Generic lightweight roles `simple` / `simple_json` handle cheap one-shot (and structured) calls that don't warrant a full agent.

Treat this contract and these specs as the source of truth; the summary table above is just the index.

### Deep specs for the roles that decide success

Three roles carry the program: the Primary Agent (does it plan well?), the Pentester (does it act effectively and safely?), and the Reporter (is the deliverable any good?). Pin these down hard — the rest can follow the contract above.

#### Primary Agent (orchestrator)

Example system prompt:

```
You are the orchestrator of an authorized penetration test. You own ONE objective against ONE approved scope. You never run tools yourself — you plan, delegate to specialists, and decide when the objective is met.

Rules:
- Act only within the authorized scope: {{scope}}. If a step would touch anything outside it, stop and ask the user.
- Work in small subtasks. For each, pick the right specialist and the smallest tool set.
- Before new work, retrieve relevant prior findings (memorist). Do not repeat work already done.
- Prefer evidence over assumption: a finding is real only once a tool confirms it.
- Any Tier 2+ action (exploitation, state change, destructive) requires human approval — request it, do not assume it.
- When the objective is met, or you are blocked, call the reporter and stop.

Objective: {{objective}}
Known findings: {{memory_summary}}
```

Decision output (each turn):

```
{
  "thought": "brief reasoning, never sent to the target",
  "action": "delegate | update_plan | ask_user | finish",
  "subtask": {
    "id": "string",
    "goal": "string",
    "assigned_agent": "pentester | searcher | enricher | coder | installer | reporter",
    "inputs": "string"
  },
  "done_reason": "string | null"
}
```

#### Pentester

Example system prompt:

```
You are a penetration tester executing one subtask inside an isolated sandbox against an authorized target. You run real tools, read their output, and decide the next action.

Rules:
- Target is limited to: {{scope}}. Never send traffic outside it.
- One command at a time via the terminal tool; state why before you run it.
- Read the FULL output before the next step; extract concrete findings (host, port, service, version, vuln, evidence).
- Enumeration is yours to run within scope. Exploitation, state-changing, and destructive actions (Tier 2+) require an approved human gate — request approval and wait; never launch them unprompted.
- Escalate only as the subtask requires; do not pivot beyond its goal.
- Stop when the goal is reached, you are blocked, or your tool-call budget is spent. Return findings.

Subtask: {{subtask}}
```

Step / finish output:

```
{
  "rationale": "why this command",
  "tool": "terminal | file | search",
  "command": "string",
  "findings": [
    {
      "type": "host | port | service | vuln | credential | note",
      "value": "string",
      "evidence": "the output that supports it",
      "severity": "info | low | medium | high | critical | null"
    }
  ],
  "subtask_status": "in_progress | done | blocked"
}
```

#### Reporter

Final report output:

```
{
  "title": "string",
  "scope": "string",
  "executive_summary": "string",
  "findings": [
    {
      "title": "string",
      "severity": "low | medium | high | critical",
      "confidence": "confirmed | needs-review | false-positive",
      "affected": "string",
      "description": "string",
      "evidence": "string",
      "reproduction_steps": ["string"],
      "cwe": "string | null",
      "cvss": "string | null",
      "remediation": "string",
      "references": ["string"]
    }
  ],
  "methodology": "string",
  "appendix_commands": ["string"]
}
```

The Reporter reads accumulated findings from memory, dedupes them, assigns severity consistently, and writes to this schema; the UI renders it and exports to Markdown/PDF.

The schema carries three fields a usable report needs beyond a raw severity label: a per-finding **confidence/status** (`confirmed | needs-review | false-positive`) so triage is explicit rather than every hit asserted as real; **reproduction_steps** (the exact commands to re-observe it); and **cwe / cvss** alongside the severity for consistent, defensible scoring.

**Why these three:** the orchestrator's delegate feeds the Pentester's subtask; the Pentester's findings feed memory; the Reporter reads them back. Make this data flow the backbone — get these three schemas right and the other agents are plumbing.

## 6. Memory system

Memory is what lets long, multi-host engagements stay coherent without blowing the context window — and for this application it needs more than one vector store, because pentest knowledge is structured and evidence-bearing, not just text to recall by similarity.

**Two stores, different jobs:**

- **Structured findings store (source of truth)** — relational tables in PostgreSQL for the hard facts: hosts, ports, services + versions, vulnerabilities, credentials, and the evidence behind each. This answers precise queries ("open ports on host X", "creds recovered so far") and is what the Reporter reads. Every row carries provenance: which tool, which command, which subtask, timestamp.
- **Vector recall (pgvector)** — embeddings over narrative memory: agent observations, notes, summaries, page/search excerpts. For semantic recall ("have we seen something like this before"), not for authoritative facts.

**Don't embed raw tool output.** nmap/sqlmap dumps are huge and mostly noise. Pipeline: run tool → capture full raw output to per-flow file storage (MinIO) → an extraction step writes structured findings to the relational store and a short note to vector memory → keep a pointer to the raw file. Embed the extracted note, never the dump.

**Three functional layers over those stores:**

- **Working memory** — the active subtask's recent state, assembled fresh each step within a token budget.
- **Long-term memory** — durable findings/notes for the whole flow (structured store + vectors).
- **Episodic memory** — the ordered log of actions: which tool ran, with what command, what it returned (ties to the live stream and the report appendix).

**Retrieval = hybrid, filtered, recency-aware.** The Memorist combines keyword/BM25 and vector similarity, filters by metadata (flow, host, phase, finding type), favors recent items, and returns a deduped, budgeted context set — not a raw top-k. Structured lookups ("list services on host X") hit the relational store directly, bypassing the vector index.

**Context assembly is explicit.** Each agent step builds its prompt from the subtask + a budgeted slice of working memory + Memorist's retrieval + the running summary — a deliberate assembly step with a token budget, never a blind concatenation of everything.

**Summarization that can't lose facts.** Chain summarization condenses only the narrative to stay within context; it never rewrites or drops structured findings, which stay retrievable verbatim from the relational store. Preserve a QA/key-facts section (SUMMARIZER_*, ASSISTANT_*); keep size limits configurable.

**Embeddings** are a separate, swappable provider (EMBEDDING_URL/KEY/MODEL/PROVIDER, batch size, max text bytes), independent of the chat LLM.

**Scope & reuse.** Memory is isolated per flow and per TENANT_ID. Optionally allow curated cross-engagement reuse (knowledge from past authorized targets) as a separate, explicitly-enabled long-term layer — never on by default, and never mixing one client's data into another's.

**Optional knowledge graph (Graphiti + Neo4j).** A beta layer that ingests flow events asynchronously into a temporal entity/relationship graph; agents get a graphiti_search tool when enabled. Best for relationship queries across hosts and findings. It complements — doesn't replace — the structured store and pgvector. Off by default (GRAPHITI_ENABLED=false).

**Build order note:** ship the structured findings store + pgvector recall + hybrid retrieval first — that's the reliable core. Add the graph only when relationship queries across a large engagement justify it.

## 7. Tool / function catalog

Tools are the function-call surface agents use. Define each as a typed schema (name, description, JSON args) the LLM can call; the backend executes it and streams the result back into the agent loop. Minimum set:

| Tool | What it does |
| --- | --- |
| terminal | Run a shell command in the flow's sandbox container; stream stdout/stderr; enforce a timeout (TERMINAL_TOOL_TIMEOUT, default 1200s, cap 10800s) |
| file | Read/write/list files in the sandbox and per-flow MinIO storage |
| search | Query the configured web/vuln search providers (returns ranked results) |
| scraper / browse | Fetch and render a page through the isolated scraper service; return clean text |
| memorist | Semantic retrieval from pgvector long-term memory |
| graphiti_search | Query the knowledge graph (only when Graphiti is enabled) |
| subtask_list | Create/update the structured subtask breakdown for the flow |
| coder | Generate code/scripts (delegated to the Coder agent) |
| search_delegate / sub-agent call | Delegate a narrow job to a specialist agent (searcher, enricher, memorist, pentester, etc.) |
| report | Produce or update the final report (delegated to Reporter) |
| ask_user | Ask the human a clarifying question mid-flow (gated by ASK_USER) |

**Execution tools are the sensitive ones.** terminal and file run inside the sandbox only. Log every call as a distinct, streamable event (tool_execution_terminal, tool_execution_file) so the UI, memory, and — if enabled — graph ingestion all see it. Give the orchestrator a way to pick the sandbox image per subtask (DOCKER_IMAGE_SELECTION_MODE: llm lets the model choose from DOCKER_ALLOWED_IMAGES, fixed pins DOCKER_DEFAULT_IMAGE / DOCKER_DEFAULT_IMAGE_FOR_PENTEST).

### Tool contracts

Each tool is a typed function the LLM calls; the backend validates the args, executes, streams the result into the agent loop, and logs it as an event. Enforce least privilege — a role may call only the tools it is granted. The table above is the index; the contracts below are the spec.

**Execution tools (sandbox only — the sensitive ones)**

- **terminal** — run one shell command in the flow's sandbox.
  - Args: `command` (string), `timeout_s` (int, ≤ TERMINAL_TOOL_TIMEOUT), `cwd` (string, optional).
  - Returns: `stdout`, `stderr`, `exit_code`, `duration_s`, `truncated`; full output saved to file storage as `raw_ref`.
  - Callers: Pentester, Installer, Coder.
  - Guardrails: scope-check any target in the command; enforce the risk-tier gate (below); hard timeout; output capped and streamed; container destroyed at flow end.
- **file** — read / write / list / delete files in the sandbox and per-flow storage.
  - Args: `op` (read|write|list|delete), `path` (string), `content` (string, write only), `storage` (sandbox|flow).
  - Returns: op-specific result; `raw_ref` for large reads.
  - Callers: Coder, Installer, Pentester, Reporter. Guardrails: paths confined to sandbox/flow roots; size limits.

**Knowledge tools**

- **search** — query the enabled search/vuln providers.
  - Args: `query` (string), `providers` (array, optional), `max_results` (int).
  - Returns: ranked `results[]` of `{title, url, snippet, source}`, deduped across providers.
  - Callers: Searcher, Enricher, Pentester (delegated).
- **scraper** — fetch and render a page via the isolated scraper service.
  - Args: `url` (string), `render` (bool), `max_bytes` (int).
  - Returns: `text` (cleaned), `status`, `raw_ref`.
  - Callers: Enricher, Searcher. Guardrails: isolated, not proxied, output treated as untrusted input.
- **memorist** — hybrid retrieval over memory (§6).
  - Args: `query` (string), `filters` (`{flow, host, phase, finding_type}`), `k` (int), `mode` (hybrid|vector|structured).
  - Returns: deduped, budgeted `items[]` of `{text, kind, provenance, score}`; structured mode returns rows from the findings store.
  - Callers: Primary Agent, Pentester, Reporter.
- **graphiti_search** — query the knowledge graph (only when enabled).
  - Args: `query` (string), `scope` (flow by default). Returns: `entities[]`, `relations[]`. Callers: any role granted it.

**Orchestration tools**

- **subtask_list** — create / update the flow's subtask breakdown.
  - Args: `op` (set|update), `subtasks[]` of `{id, goal, assigned_agent, status, inputs}`. Returns: the current list. Callers: Primary Agent, Planner. Emits subtask events to the UI.
- **delegate** — hand a subtask to a specialist agent.
  - Args: `agent` (role), `subtask` (object), `budget` (int, optional override). Returns: the specialist's structured output. Callers: Primary Agent (and Assistant when ASSISTANT_USE_AGENTS).
- **report** — produce / update the final report (delegates to Reporter).
  - Args: `op` (generate|update). Returns: the report object (Reporter schema in §5). Callers: Primary Agent, Reporter.
- **ask_user** — ask the human a question mid-flow (gated by ASK_USER).
  - Args: `question` (string), `choices` (array, optional). Returns: the user's answer; sets the flow to waiting until answered. Callers: Primary Agent, Pentester.

**Cross-cutting rules (every tool).** Validate each call against the caller's allowed set and the flow scope; enforce the risk-tier gate (below); log it as a streamable event (tool_execution_terminal, tool_execution_file, …); count it against the agent's tool-call budget; and route any output that yields findings through the extraction step into the memory stores. Execution-tool image selection follows DOCKER_IMAGE_SELECTION_MODE (fixed, or llm from DOCKER_ALLOWED_IMAGES).

### Tool risk tiers & the human-approval gate

Enumeration and exploitation are not the same risk, and an industry-grade tool must not treat them as one. Classify every tool action into a risk tier and gate the dangerous ones — autonomous *exploitation* is off by default.

- **Tier 0 — passive / recon.** OSINT, search, scraping, read-only lookups. Auto.
- **Tier 1 — active, non-intrusive.** Port/service/version scans, directory brute-force, unauthenticated vuln checks. Auto within scope.
- **Tier 2 — intrusive / state-changing.** Authenticated brute-force, write-injection, exploit launch (Metasploit exploit modules, `sqlmap --os-shell`), uploads, config changes. **Requires an explicit human approval** (`ask_user` approval gate) before the command runs, unless the engagement is flagged `autonomous_exploitation=true` for that scope.
- **Tier 3 — destructive / DoS / lateral movement / data exfiltration.** Never autonomous; human-approved per action, and off unless the RoE explicitly permits it.

Tag each catalog tool (and, where feasible, each command pattern) with its tier; the backend enforces the gate before dispatch, logs the decision, and streams the approval request to the UI. Add engagement-level blast-radius caps (max concurrent exploit attempts, max hosts touched per minute) so a looping agent can't turn an authorized test into an incident.

## 8. Flow lifecycle

The subtask loop — run → extract → "more subtasks?" — is the engine; the scope gate, the sandbox, and the oversight box are the core objectives made mechanical.

A flow is one engagement, modeled as a state machine with streamed events throughout. The lifecycle is where the core objectives become mechanics: authorized scope is gated at creation and checked on every tool call; hard isolation means execution happens only in sandboxes; autonomy with oversight means agents self-direct while monitors can intervene and the user can stop or answer at any point; and everything is observable — every message, tool call, terminal line and status change streams live. Provider independence sits underneath: the model behind any step is swappable.

- **Create.** User submits an objective + authorized scope + the Rules of Engagement (§12). Backend validates the RoE and engagement window, creates a flow, provisions its sandbox container(s) and per-flow storage, assigns a port from the sandbox range.
- **Plan (optional).** If planning is enabled, the Planner emits a 3–7 step plan. Otherwise the Primary Agent plans inline.
- **Decompose.** The orchestrator builds a subtask list (subtask_list tool). Each subtask has a goal, an assigned agent, and a status.
- **Execute.** For each subtask, the assigned specialist runs its loop: think → call tools (terminal/file/search/scraper/sub-agent) → observe → repeat, within its call budget. Execution tools run in the sandbox; Tier 2+ actions pause for approval; output streams live.
- **Remember.** Results are embedded into pgvector; long chains are summarized; if enabled, events are ingested into the graph. Memorist retrieves prior context as needed.
- **Monitor (optional).** Execution Monitor / Adviser watches for loops or excess calls and intervenes; Reflector catches the no-tool-call failure mode.
- **Report.** When subtasks complete (or the user stops the flow), Reporter assembles the final report from accumulated findings.
- **Deliver & teardown.** Report is viewable/exportable (web, clipboard, Markdown, PDF). Sandbox containers are torn down; files persist in per-flow storage.

Statuses to track per flow and per subtask: `created`, `running`, `waiting` (for user input), `finished`, `failed`, `stopped`. Every message, tool call, terminal line, and status change is an event pushed over GraphQL subscriptions so the UI mirrors backend state in real time. Flows are pausable, resumable, and stoppable by the user at any point.

**Where each core objective lives in the lifecycle:**

- **Authorized testing only** — scope + RoE acknowledged at Create, enforced on every target in a terminal/search call; out-of-scope → refuse or ask_user.
- **Hard isolation** — all tool work runs in the per-flow sandbox at Execute; containers are torn down at Deliver.
- **Exploitation gated** — Tier 2+ actions pause the flow for human approval at Execute.
- **Autonomy with oversight** — Execute runs unattended, but Monitor/Adviser and Reflector can intervene and the user can stop or answer (waiting) at any step.
- **Everything observable** — every phase emits streamed events to the UI, Langfuse, and the logs.
- **Provider independence** — the model behind any agent step is config-driven and swappable, with fallback.

## 9. LLM provider abstraction

No agent code references a vendor directly. One provider-agnostic layer sits between agents and models, so swapping a model is a config change, never a code change. For this system — many agents, long runs, heavy tool use, sensitive target data — the layer must do more than route API calls.

**Interface contract.** Every adapter implements one method, `complete(messages, tools, model, opts) → response`:

- **Input** — normalized `messages[]` (role, content, tool results), `tools[]` (normalized schema), and `opts` (temperature, max_tokens, stop, json_schema, stream callback, timeout).
- **Output** — content, normalized `tool_calls[]`, `stop_reason` (stop | tool_calls | length | error), `usage` (prompt_tokens, completion_tokens, reasoning_tokens, cost estimate), and the raw provider response for tracing.
- **Streaming** — a token/delta callback plus incremental tool-call assembly; partial-stream failures must surface, not hang.

**Tool-call normalization (the hard part).** Providers express tool calls differently — OpenAI tools, Anthropic tool_use, Gemini function declarations, text-only models none. The layer maps a single internal tool schema and tool-call / tool-result representation both ways, and emulates tool-calling via structured prompting + parsing for models without native support. Agents only ever see the normalized form.

**Capability descriptors.** Each registered model carries a descriptor: context_window, native_tools, json_mode, reasoning, vision, max_output, cost_per_1k (in/out). The orchestrator and the memory/summarizer layer read these to adapt — route a large-context subtask to a big-window model, fall back to prompt-based tools where native_tools is false, and size the context budget (ties to §6).

**Resilience & fallback chain.** Not one spare provider — an ordered chain with per-error-type policy:

- Retry with exponential backoff + jitter on transient and rate-limit errors.
- On context_length_exceeded: trim/summarize (§6) and retry before failing over.
- On hard provider error: fail over to the next provider in the chain (LLM_FALLBACK_PROVIDER is the baseline).
- Enforce timeouts (HTTP_CLIENT_TIMEOUT) and a circuit breaker, so one dead provider never stalls every flow.

**Providers (behind the interface).** Direct: OpenAI, Anthropic, Gemini, AWS Bedrock, Ollama, DeepSeek, GLM, Kimi, Qwen, MiniMax, Mistral, xAI. Custom / self-hosted: any OpenAI-compatible endpoint, Azure OpenAI (LLM_SERVER_API_TYPE=azure|azure_ad), vLLM. Aggregators: OpenRouter, DeepInfra, Atlas Cloud. Each is configured by key + URL + provider/type selector, with alternative auth where offered (Bedrock bearer/access-key, Anthropic workload-identity federation). Embeddings and the summarizer are separate, swappable providers (§6).

**Model routing.** Static per-role assignment is the baseline — strong models to Generator/Refiner/Pentester, cheap models to Reflector/Searcher/Enricher, generic simple / simple_json for one-shot structured calls. Allow dynamic overrides by task (context size, complexity, cost), and use provider prompt caching for the repeated role/system prompts to cut cost on long multi-agent runs.

**Cost governance.** Track tokens and cost on every call (stream to Langfuse), aggregate per flow, and enforce a per-flow budget cap that pauses the flow or downgrades models when hit. Surface cost per flow in the UI.

**Data governance (a control, not an option).** Findings and target data are sensitive. Support a local-only mode per flow/tenant that pins all LLM, embedding, and summarizer calls to self-hosted models (Ollama / vLLM) and refuses any external provider — so a sensitive engagement never sends target data off-box. PROXY_URL routes external calls where they are allowed; keys live in env/secrets and are never logged.

## 10. Search & scraping integrations

Agents research the web and vulnerability sources through a pluggable search layer. Each provider is independently toggleable and keyed; the search tool fans out to what's enabled and merges results. For a pentest tool two things matter beyond "it works": results must be deduped and provenance-tagged (they become findings-context in memory), and all fetched content is untrusted input to the LLM.

**Provider interface.** One adapter contract: `search(query, opts) → results[]` of `{title, url, snippet, source, published_at?}`. The layer runs enabled providers in parallel, dedupes by URL/title, tags each result with its source, and returns a ranked, budgeted set. A provider missing its key is skipped, never fatal — graceful per-provider degradation.

**Providers:**

- **Tavily** (TAVILY_API_KEY) — AI search.
- **Firecrawl** (FIRECRAWL_API_KEY, FIRECRAWL_API_URL) — search + scrape.
- **Perplexity** (PERPLEXITY_API_KEY; model, context size, timeout).
- **Traversaal** (TRAVERSAAL_API_KEY).
- **DuckDuckGo** (DUCKDUCKGO_ENABLED; region, safesearch, time range) — no key.
- **Google CSE** (GOOGLE_API_KEY, GOOGLE_CX_KEY).
- **Sploitus** (SPLOITUS_ENABLED) — exploit / CVE search, the provider most specific to pentest work.
- **SearXNG** (SEARXNG_URL; categories, language, safesearch) — self-hosted meta-search that keeps queries off third parties (matters under data governance).
- **Internal fallback** (WEB_SEARCH_INTERNAL_ENABLED; max sites, max bytes) — built-in last resort.

**Scraper service.** A separate, isolated browser service renders pages agents can't fetch as plain HTTP. Config: public/private URLs, listen IP/port, basic auth (LOCAL_SCRAPER_USERNAME/PASSWORD), max concurrent sessions. It is isolated from the backend, not routed through PROXY_URL, runs headless, and has no access to the agent sandboxes.

**Untrusted-content handling (required).** Search snippets and scraped pages are a prompt-injection surface — a target's page can try to hijack an agent. Treat all fetched text as data, never instructions: wrap it in clear delimiters, treat instruction-like text as content to display and never to follow (delimiting and stripping are best-effort only and must never be the sole defense), cap size (max_bytes), and never let fetched content change scope or trigger tools on its own. The load-bearing controls are structural isolation and the no-tool/no-scope-change constraint, backed by the §7 approval gate for any action derived from fetched content. Store the cleaned extract + a raw_ref; enrichment lands in narrative memory, never written straight into the structured findings store.

**Degradation & governance.** With no providers configured the system still runs — search tools return empty. Under local-only mode (§9), prefer SearXNG / internal search and disable external providers so queries about a sensitive target never leak to third parties.

## 11. Web UI (React + TypeScript)

A single-page app whose job is to make autonomous agent work legible, controllable, and auditable in real time. Data comes over GraphQL (queries + subscriptions); the operator is often watching several flows at once. Build it around the core objectives: oversight (see and stop everything), authorized scope (shown and enforced in the UI), observability (nothing happens off-screen).

**Views:**

- **Flows dashboard** — all engagements with status, target/scope, created time, cost-so-far; create-flow (with the authorized-scope + RoE acknowledgement form); stop / resume / delete; a global *halt-all* control.
- **Flow workspace (main screen):**
  - **Live activity stream** — interleaved agent messages, tool calls, and terminal output as events arrive, each attributed to an agent/role and tool; collapsible per agent/subtask.
  - **Terminal view** — raw sandbox stdout/stderr for the running command, with the command and exit status; link to the full raw_ref output.
  - **Subtasks panel** — the orchestrator's subtask list with per-subtask status and assigned agent; the plan as it evolves.
  - **Scope & controls** — the authorized scope shown prominently, a visible Stop control, the pending Tier 2+ approval prompts, and the ask_user prompt surfaced here when a flow is waiting.
  - **Findings view** — the structured findings store for the flow (hosts, ports, services, vulns, creds) with severity, confidence, and evidence/provenance; the graph view when Graphiti is on.
  - **Files panel** — per-flow artifacts from MinIO (browse / download).
  - **Report view** — the rendered report with copy / Markdown / PDF export.
- **Settings** — LLM providers + per-role model assignment, search providers, agent limits + beta toggles, per-flow budget cap + local-only mode, API tokens, user/role management.
- **Auth** — login (force default-admin password change on first login), optional Google/GitHub OAuth.
- **Monitoring links** — out to Grafana, Langfuse, Neo4j browser when those layers are deployed.

**UX requirements.** Streaming must feel immediate (subscriptions, not polling); long outputs virtualized; every running flow interruptible from the UI; nothing blocks on a slow agent. Make the authorized-use requirement and the active scope impossible to miss on the create-flow and workspace screens — the operator should never be unsure what the agents are allowed to touch.

## 12. Sandbox & security model

This is the part that must not be wrong: a prompt-injected or misbehaving agent must never reach the host, another flow, or anything outside the approved scope. Treat this section as a hard requirement, not guidance.

**Container isolation:**

- Each flow's tool execution runs in ephemeral, per-flow Docker containers, torn down after the flow. One flow never shares a container with another.
- Run containers non-root, read-only root filesystem where possible, dropped capabilities (`--cap-drop ALL`, add back only what a tool needs), no-new-privileges, a seccomp/AppArmor profile, and CPU/memory/pids limits to blunt resource exhaustion and escape attempts.
- Never mount the host Docker socket into an agent sandbox — that grants host control. If Docker-in-Docker is needed, use a hardened dind daemon over TLS on a separate worker node (DOCKER_INSIDE_HOST, DOCKER_INSIDE_TLS_VERIFY, DOCKER_INSIDE_CERT_PATH); setting DOCKER_INSIDE_HOST stops the host socket from being auto-mounted. Prefer a least-privilege socket proxy over any raw socket.
- Image control: DOCKER_ALLOWED_IMAGES whitelist; DOCKER_IMAGE_SELECTION_MODE = fixed (pin) or llm (model picks from the whitelist only). Separate default images for general vs pentest work; pin digests, not floating tags.
- Startup isolation self-test (DOCKER_INSIDE_POLICY_TESTS) that verifies sandboxes are actually isolated before the system accepts work.

**Network & egress:**

- Sandboxes get their own Docker network, isolated from the backend and from each other.
- Sandboxes publish out-of-band callback ports in a fixed range (DOCKER_PORTS_BASE, e.g. 28000–29999) for reverse shells / callbacks during authorized testing.
- Egress is the scope boundary made real: enforce a default-deny egress allowlist on the sandbox network so outbound traffic can only reach the authorized scope — this, not command-string parsing, is the scope boundary that actually holds, so even a confused agent can't reach a host it wasn't authorized to touch.

**Scope enforcement (first-class, not operator discipline):**

- Store an explicit authorized scope per flow (hosts / CIDRs / domains) plus an acknowledged authorization.
- Validate the target of every terminal / search / scrape action against the scope before execution; out-of-scope → refuse and surface via ask_user.
- Command/argument scope-parsing is **defense-in-depth, never the sole gate** — a shell makes it bypassable (command substitution, variables, pipes, redirection, DNS tricks). The authoritative boundary is the network egress allowlist above. Pin DNS and resolve every hostname to an in-scope IP before the tool runs; reject on resolution drift.
- Creating a flow requires the authorized-use acknowledgement; log who acknowledged it and when.

### Authorization & Rules of Engagement (RoE)

An acknowledgement checkbox is not authorization. Make the RoE a first-class, stored, immutable artifact that a flow cannot start without:

- **Captured fields:** authorizing party + their role, client/target organization, in-scope hosts/CIDRs/domains, explicit exclusions, allowed technique tiers (see §7 risk tiers), engagement window (start/end timestamps), and emergency contacts.
- **Enforced window:** testing is refused before the start and after the end; a flow still running at expiry auto-stops and tears down its sandboxes.
- **Immutable & auditable:** store the signed RoE and hash it, link every flow and every tool execution back to it, and surface it in the report. Who approved what, and when, must be reconstructable.

**Access, tenancy & secrets:**

- Local accounts (default admin password must change on first login) + optional Google/GitHub OAuth; API via revocable Bearer tokens.
- **RBAC, not just tenancy.** Roles: *admin* (config, users, tokens), *operator* (create/run flows in their tenant), *viewer* (read-only — findings, reports, dashboards). Authorize every flow/finding/token action against the caller's role and ownership; issue read-only tokens for CI and dashboards.
- TENANT_ID isolates instances sharing Postgres/Neo4j/Langfuse/worker; enforce per-tenant isolation in every query — no cross-tenant reads.
- **Encryption at rest.** The findings store holds credentials and evidence — toxic if leaked. Encrypt the findings DB and MinIO at rest, hold keys in a KMS/secret store, and keep recovered-credential fields encrypted (decrypt only on explicit, audited access), on top of the redaction below.
- **Retention & purge.** Per-engagement data retention with an explicit purge (crypto-shred keys + delete artifacts) when an engagement closes; engagement data is a liability once the test is over.
- TLS externally (SERVER_USE_SSL, certs), CORS_ORIGINS, TRUSTED_PROXIES, signed cookies (COOKIE_SIGNING_SALT); bind the UI to localhost by default.
- Secrets in env/secret store, never in images or logs; redact recovered credentials in tool output before they leave the findings store.

**Known trade-off:** the single-node core service needs Docker access to manage sandboxes (runs privileged/root). That is exactly why the two-node dind-over-TLS option exists — use it for any deployment handling real engagements.

## 13. APIs

Two surfaces over the same core, both token-authenticated, both scope- and tenant-aware.

**GraphQL (primary, drives the UI).**

- **Queries:** flows (list + detail with status, scope, cost), subtask(s), messages/events, findings (structured store), files, providers/models config, me.
- **Mutations:** createFlow(objective, scope, roe, ack), stopFlow, resumeFlow, haltAll, approveAction, answerAskUser, updateSettings (providers, model assignments, limits, toggles, budget cap, local-only mode), createApiToken / revokeApiToken.
- **Subscriptions (the real-time backbone):** flowStatusChanged, messageAdded, toolCallEvent (incl. tool_execution_terminal / tool_execution_file), terminalOutputChunk, subtaskUpdated, findingAdded, approvalRequested, costUpdated. The UI runs live off these, not polling.

**REST (automation / integrations).**

- Mirror the core flow operations: POST /flows (create), GET /flows, GET /flows/{id}, POST /flows/{id}/stop, POST /flows/halt-all, GET /flows/{id}/report, GET /flows/{id}/findings, GET /flows/{id}/files/{ref}.
- Bearer tokens per user; version the API (/api/v1).

**Auth & authorization.**

- Session login for the UI (local accounts; force default-admin change on first login).
- OAuth: Google (OAUTH_GOOGLE_CLIENT_ID/SECRET), GitHub (OAUTH_GITHUB_CLIENT_ID/SECRET).
- Every request is scoped to the caller's tenant and role; tokens revocable from settings; authorize every flow/finding access — no cross-tenant reads.

**Contract hygiene.** Generate a typed GraphQL schema and share generated types with the frontend; version REST; expose a GraphQL playground + REST docs; rate-limit both. The createFlow scope + RoE + acknowledgement fields are required — the API is also a place scope must be enforced, not just the UI, since automation can create flows without a human on the create screen.

## 14. Observability & analytics

Two independent, optional stacks. Core runs without them; wire each behind its own Compose file. For an autonomous system running real tools, observability is a core objective — nothing should happen that you can't later reconstruct.

**Observability (infra/app telemetry):**

- Backend emits OpenTelemetry traces, metrics, and logs; an OTel collector fans out to VictoriaMetrics (metrics), Jaeger (traces), Loki (logs); Grafana dashboards over all three (localhost:3000). Node exporter + cAdvisor for host/container metrics.
- Trace the agent loop: one trace per flow, spans per subtask, per agent step, and per tool call (tool, duration, exit status) — so you can replay exactly what an agent did and when.
- Metrics that matter here: active flows, tool-call rate and failures, sandbox count/lifetime, LLM latency and error rate by provider, budget consumption. OTEL_HOST, gRPC/HTTP listen addresses; PPROF_ADDR for Go profiling (off when empty).
- **Alert, don't just chart, on safety-critical events** — page on any out-of-scope attempt, isolation self-test failure, approval-gate denial, per-flow budget breach, or abnormal sandbox count/lifetime. Dashboards are for review; these need to interrupt someone.

**LLM analytics (Langfuse):**

- Trace every LLM call — prompt, response, tokens, latency, cost — tagged by flow, agent/role, and model, so you can see what the agents reasoned and what it cost.
- Langfuse runs as its own app (web + worker) backed by ClickHouse plus its own Postgres/Redis/MinIO (localhost:4000); backend configured via LANGFUSE_BASE_URL / PROJECT_ID / PUBLIC_KEY / SECRET_KEY. Change all default Langfuse init secrets before real use.
- This is where cost governance (§9) and prompt-quality debugging actually live.

**Audit angle (for a security tool).** Treat the episodic log + traces as an audit trail: every tool execution, scope decision, approval, and user action should be reconstructable after the fact — important when the tool itself touches production systems under authorization, and often a requirement for the organizations running it.

**Why both:** observability tells you the system is healthy; Langfuse tells you the agents are behaving and what they cost. Run both before any real engagement.

## 15. Supply-chain & build security

For a tool security researchers will trust and run with privilege, the build pipeline is part of the attack surface — specify it, don't leave it to the agent's defaults.

- **Pin everything.** Lock Go modules and npm deps to checksummed versions; pin base and sandbox images by digest, never floating tags; verify the AI assistant didn't invent a non-existent package (dependency-confusion / slopsquatting check).
- **Scan in CI, block on high.** SAST (gosec/semgrep for Go, semgrep/eslint-security for TS), dependency + container scanning (grype/trivy), IaC/Compose scanning, and secret scanning (gitleaks) run on every PR and fail the build on high-severity findings.
- **Provenance.** Generate an SBOM (syft) per release, sign images and release artifacts (cosign / SLSA provenance), and publish checksums so operators can verify what they run.

## 16. Deployment & configuration

Layered Docker Compose, each stack opt-in:

- `docker-compose.yml` — core (backend, pgvector/Postgres, scraper, Redis, MinIO).
- `docker-compose-graphiti.yml` — Neo4j + Graphiti.
- `docker-compose-langfuse.yml` — Langfuse + ClickHouse + deps.
- `docker-compose-observability.yml` — OTel collector, VictoriaMetrics, Jaeger, Loki, Grafana, exporters.
- `docker-compose.e2e.yml` — end-to-end test harness.

**Requirements:** Docker; ~2 vCPU, 4 GB RAM, 20 GB disk for core (more with optional stacks).

**Ports (defaults):** UI/API 8443 (HTTPS, bound to localhost); Grafana 3000; Langfuse 4000; Neo4j browser 7474; Graphiti docs 8000/docs; sandbox callback range 28000–29999.

**Installer.** An interactive installer (Linux/macOS/Windows) that writes `.env` from prompts, generates strong secrets (never ships defaults into a real deploy), lets you pick which optional stacks to enable, and brings the chosen Compose files up.

**Configuration (`.env`, with a thorough `.env.example`).** Grouped: core/identity (DATA_DIR unique per instance, TENANT_ID, DOCKER_PORTS_BASE, ASK_USER), images, LLM providers, embeddings/summarizer, agent limits/toggles, database, scraping, search engines, observability, container/sandbox, networking/TLS/OAuth, budget + local-only mode, and the optional Graphiti/Langfuse blocks.

**Deployment hardening (for real engagements):**

- Use the two-node setup — backend on one node, sandboxes on a worker running dind over TLS — so sandbox workloads never share the host with the control plane.
- Change every default secret (admin, Postgres, Langfuse init, cookie salt); the installer should enforce this.
- Put the UI behind your own reverse proxy / VPN; keep 8443 off the public internet.
- Back up the structured findings store and per-flow files (MinIO) — these are the engagement record — and apply the retention/purge policy (§12) when the engagement closes.

**Single-node note:** the core service runs privileged/root because it manages Docker — acceptable for labs, but prefer the two-node split for anything touching production targets. Keep DATA_DIR unique per instance.

## 17. Build order / milestones

Hand the coding agent one phase at a time. Each phase should end runnable and tested.

1. **Scaffold & infra.** Repo layout, Go backend skeleton, React/TS app, Postgres+pgvector, Redis, MinIO, base docker-compose.yml, .env.example, auth with first-login password change. **Stand up the mock LLM provider and mock/record-replay sandbox harness here, before any real sandbox exists.**
2. **LLM abstraction.** Provider interface + one adapter (e.g. OpenAI-compatible), streaming, tool-calling, per-role model config. *Gate: a single agent can chat and call one tool.*
3. **Scope gate & sandbox execution.** The scope gate (egress allowlist + DNS pinning + arg validation) and isolation self-test first; then ephemeral Docker containers, terminal + file tools, image whitelist/selection, timeouts, no host socket. *Gate: an agent runs nmap in a sandbox and streams output; an out-of-scope target is refused.*
4. **Agent system & flow engine.** Primary Agent + specialists, subtask_list, the flow state machine, risk-tier approval gate, GraphQL subscriptions streaming every event. *Gate: a full flow runs end to end on a lab target; a Tier 2 action pauses for approval.*
5. **Memory.** pgvector storage + embeddings + memorist retrieval + chain summarization. *Gate: a long flow stays coherent within context limits.*
6. **Search & scraper.** Pluggable search providers + isolated scraper service + search/scraper tools.
7. **UI depth.** Flow workspace (activity stream, terminal, subtasks), files, memory view, settings, report view with Markdown/PDF export.
8. **Reporting.** Reporter agent + report assembly + exports.
9. **Beta agent controls.** Execution Monitor/Adviser, Planner, Reflector — all flag-gated and off by default.
10. **Optional layers.** Graphiti+Neo4j, Langfuse+ClickHouse, OTel+VictoriaMetrics/Jaeger/Loki/Grafana — each its own Compose file.
11. **Hardening & deploy.** REST API + Bearer tokens, OAuth, RBAC, tenant isolation, encryption-at-rest, dind-over-TLS worker option, supply-chain CI, installer script, docs.

Minimal viable core = phases 1–7. Everything from 8 on is additive.

## 18. Guardrails & definition of done

**Non-negotiables (fail the build if any is violated):**

- No tool execution ever runs on the host — only in sandboxes. The host Docker socket is never mounted into an agent sandbox by default.
- Flows require an acknowledged authorized scope and a valid RoE within its engagement window; the system refuses actions against out-of-scope targets.
- Autonomous exploitation is off by default; Tier 2+ actions require an explicit human approval.
- The authoritative scope boundary is a default-deny network egress allowlist; command parsing is defense-in-depth only.
- No LLM vendor is hard-coded; models are config-driven and swappable, with a working fallback.
- Every agent action (message, tool call, terminal line, status change) is logged, streamed, and interruptible, and a global *halt-all* stops every flow and tears down all sandboxes at once.
- All default credentials and secrets must be changed on first run; the installer enforces this.
- Scraped and tool-returned content is treated as untrusted input to agents (guard against prompt injection from it).

**Definition of done:**

- A user can create an authorized flow, watch agents plan and run real tools in a sandbox live in the UI, approve a gated action, and get an exportable report — all self-hosted via Compose.
- Core (phases 1–7) runs on the minimum spec with a single configured LLM provider and no optional stacks.
- Each optional stack can be enabled independently without touching core.
- Backend and critical paths have tests; an e2e Compose harness exercises a full flow.
- README documents setup, the .env, the security model, and the authorized-use requirement.

**Additional non-negotiables & test gates:**

- **Every phase gate is executable** — a command plus an expected result, not prose; CI runs them.
- **Deterministic CI** — tests run against a mock LLM provider and a record/replay (or fully mocked) sandbox. CI **never** sends traffic to a real target; the only live tools run against a disposable lab container the harness owns.
- **Adversarial scope-gate tests** — fuzz the scope/command validator with known bypass payloads (command substitution, encoded hosts, DNS rebinding, redirects); a bypass fails the build.
- **Isolation self-test in CI** — the sandbox isolation self-test (no host socket, dropped caps, egress locked) runs in CI and blocks release on failure.
- **Global kill-switch** — the *halt-all* control (UI + REST) is tested: it stops every running flow and tears down all sandboxes at once.

**Final reminder for the coding agent:** this system can cause real harm if misused. Build the safety rails as load-bearing features, not afterthoughts, and surface the authorized-use requirement prominently in the UI and docs.
