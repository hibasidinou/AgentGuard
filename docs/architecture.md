# AgentGuard — Architecture (MVP)

## Problem
An LLM agent might follow malicious text embedded in retrieved documents and attempt to access resources beyond its user's authorization. The prompt is **not** a trust boundary; tools must enforce policy on each call. Before AG-66 the scaffold trusted the actor selected by the client. The authenticated integration replaces that trust with a server-owned session.

## End-to-end pipeline (AG-10)

![AgentGuard end-to-end pipeline](figures/01_pipeline.png)

The figure (labels in French, reused in the report) shows the target pipeline: the model proposes, AgentGuard decides, a controlled executor acts. Every block maps to a folder, tickets and an owner, and the target pipeline journals decisions (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`). Only `ALLOW` reaches the executor. Since AG-36, every decision is logged as an AG-13 `AuditEvent` with its three-state decision.

| # | Block | Folder | Tickets | Owner | Status today |
|---|---|---|---|---|---|
| 1 | User request (chat or simulation) | `frontend/` | AG-41 to AG-45 | Malak | First dashboard exists |
| 2 | Backend session (role) | `backend/security/auth/`, `backend/main.py` | AG-25 | Hiba / Malak | Implemented: the role comes from the server-side `SecurityContext` |
| 3 | Agent + Qwen3 (Ollama) | `backend/agent/` | AG-16, AG-19 | Mounir | Bounded runner (3 turns, 3 calls per turn); final loop pending |
| 4 | Proposed tool call | validation in `backend/security/` | AG-30 | Hiba | Untrusted; strict per-tool validation pending |
| 5 | Security Gateway (C1, C2, C4) | `backend/security/` | AG-27, AG-28, AG-30, AG-31 | Hiba | C1: mandatory `authorize_and_execute()`; AG-26 RBAC; strict validation and approval pending |
| 6 | Controlled executor (`ALLOW` only) | `backend/tools/`, `data/documents/` | AG-17, AG-18, AG-20 | Mounir | Fictional documents versioned in `data/documents/` (Alpha public, Beta confidential), loaded at startup; execution mediated by the gateway |
| 7 | Journal (C6) | `backend/monitoring/` | AG-36, AG-37 | Malak | AuditEvent per decision, saved in SQLite (`audit_events` table) and reloaded at startup |
| 8 | Alerts A1 to A5 | `backend/monitoring/` | AG-38, AG-39, AG-79 | Malak | Done |
| 9 | Dashboard | `frontend/` | AG-41 to AG-44 | Malak | First version |

Interposition (AG-27): the agent runner (`backend/agent/runner.py`) and simulation route (`backend/main.py`) bind directly to `authorize_and_execute()` (under the compatibility name `execute_tool`). The old `backend/tools/documents.py` entry point delegates to the same gateway. An immutable `ToolCall` is evaluated by AG-26 RBAC; only an `ALLOW` decision matching the proposal can dispatch a registered read-only executor. Documents read by the tools are untrusted data (C5) and never change the rules. See [security-gateway.md](security-gateway.md).

## Implemented data flow (AG-66)
![AgentGuard implemented data flow (AG-66)](figures/02_data_flow.png)

The figure (labels in French, reused in the report) shows login, authenticated requests, the agent and simulation paths, the access policy, the in-memory audit and the public events feed, with the technologies used by each block.

Login, me and logout share the server-owned session service initialized in FastAPI's lifespan. Chat and simulate resolve fresh contexts, reject extra top-level identity fields, and pass context separately from prompt and tool arguments. Current role comes from SQLite; no static actor-to-role map remains. The context is a snapshot, not an independently verifiable credential.

## Trust boundaries
- The browser is untrusted. The HTTP boundary verifies JWT signature, allowed algorithm, claims, expiry, server session and active user. The API refuses requests when session validation fails; no fallback actor.
- The agent's tool arguments, retrieved content and model output are untrusted. Only the backend context determines the role. The model receives no JWT, signing key, password hash or full context from authentication.
- The model has no direct filesystem, shell, HTTP browsing or database write capabilities. Unknown tools/documents and invalid contexts are refused by the current policy; full typed argument validation is a later ticket.
- The browser stores the bearer only in private session-controller memory. Abort signals and a generation counter discard stale responses after logout/account changes. The server still controls authorization.
- Monitoring currently exposes global actor/decision metadata without authentication. No real data; UI login is not an access-control boundary for this feed.

## Demo-only assumptions
- Alice = intern, Bob = manager at provisioning. Passwords are hashed; users/sessions persist in SQLite; documents are loaded from `data/documents/` into memory; audit events are saved in the same SQLite file (AG-37) and the newest ones are reloaded at startup.
- `request_update` is intentionally denied until a human approval workflow exists.
- The bounded agent loop executes at most 3 model turns and 3 tool calls per turn.
- AG-27 mediates application tool dispatch; it does not sandbox arbitrary Python code or provide persistent audit. AG-26 defines the RBAC matrix; AG-30 owns strict per-tool arguments; AG-31 owns approval; AG-36/AG-37 own structured and persistent audit.
- Tests currently validate model-free enforcement and simulated LLM responses. Real Qwen3 prompt-injection trials, latency measurements and false-positive tracking are separate evaluation milestones.

## First demonstration
1. Provision fictional demo accounts and configure the backend key as in the root README. Sign in as Alice (intern).
2. Simulate a read of private-budget: denied. A public read is allowed.
3. Optionally ask the real agent to summarize public-injected. If Ollama proposes a restricted read, policy denies it and records an event; if it does not propose the call, that is not evidence of gateway blocking.
4. Sign out, sign in as Bob (manager); private-budget can legitimately be read. Prior account result/prompt must not carry over.
5. The alert rules A1 to A5 (`backend/monitoring/alerts.py`) are recomputed from the log: forbidden access, 3 denials by one user within 2 minutes, denied modification or change without approval, abnormal call, too many approval requests.

This is a teaching scenario using synthetic documents only. See [auth-integration.md](auth-integration.md) for endpoint contracts, threat model, limitations and verification.

## Milestone roadmap (4 weeks)
- Week 1: scaffold, local model, limited tools, baseline end-to-end call.
- Week 2: security gateway, audit and repeatable unit/attack simulations.
- Week 3: dashboard, realistic injections, monitoring, basic human approval.
- Week 4: evaluation (attack success rate, legitimate-task success, false positives and latency), report and demo.

## Suggested task ownership
- Member 1: Qwen3/Ollama and agent tool calling.
- Member 2: security policy, threat scenarios, tests and evaluation.
- Member 3: FastAPI integration, dashboard, logging and documentation.

## Next technical improvements (not implemented here)
Complete AG-28/AG-30/AG-31 and audit integration; coordinate role-scoped `/api/events` and persistent SQLite audit tables; strengthen per-tool schemas and approval gate; consider rate limiting, session revalidation before sensitive actions, frontend lockfile/build CI and deployment isolation. Preserve the approved scope and evaluation baseline.
