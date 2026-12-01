# AG-13 — Shared API contracts: security contribution

> REVIEW DRAFT — proposed by the security contributor for Malak (ticket owner), Mounir and the whole team. AG-11 is not yet ratified. Nothing in this document changes the runtime API or grants new permissions. Do not merge as the final contract or implement dependent work until the three members validate the decisions and dependency.

## 1. Sources and current state

[AG-13 / T6](https://mounirmerghich004.atlassian.net/browse/AG-13) requires a tool-call format, a decision with ALLOW / DENY / REQUIRE_APPROVAL and reason_code, an event with timestamp, request_id, session_role, tool_name, resource_id, decision, reason_code, signal_type, latency_ms, and agreed tool names. Deliverables: backend/schemas.py and this contract document, approved by all three members.

Reviewed main [4f7a7bb](https://github.com/hibasidinou/AgentGuard/commit/4f7a7bb2c9a42daa310fba339552ce29ae1e5c33) on 2026-12-01: [main.py](../backend/main.py), [runner.py](../backend/agent/runner.py), [Ollama adapter](../backend/agent/ollama.py), [policy.py](../backend/security/policy.py), [documents.py](../backend/tools/documents.py), [audit.py](../backend/monitoring/audit.py), [dashboard](../frontend/src/App.jsx), [auth integration](auth-integration.md), [RBAC](access-control-policy.md). Neither backend/schemas.py nor this document existed at that revision. Original detailed PDF unavailable; check naming and proposal sections 03/05 with the team.

| Layer | Current shape |
|---|---|
| Authenticated simulation | POST /api/simulate {tool: Literal of current names, arguments: dict}, extra fields forbidden; SecurityContext via server dependency |
| Authenticated chat | POST /api/chat {prompt: string, 1–3000 chars}, extra fields forbidden |
| Agent model output | function.name and function.arguments; adapter may provide a JSON string |
| Internal policy | authorize(context, tool, arguments) -> frozen Decision(allowed: bool, reason: str) |
| Result | ok plus documents or document_id/content; on denial ok=false and error |
| Chat response | answer and actions [{tool, result}] |
| Audit | time, actor, tool, target, allowed, reason; in-memory; public demo feed |
| Dashboard | reads actor, tool, target, allowed, reason; alerts count blocked actions |

Existing endpoints, frontend, role permissions, error status codes, and tools must not be broken by a contract draft.

## 2. Trust and authority

The only trusted identity is the server-derived AG-25 SecurityContext. It is passed independently of model output and client JSON. No actor_id, user_id, username, role, session_id, context, authorization decision, approval assertion or executor reference from untrusted inputs can confer authority. Context type checks do not independently authenticate provenance. Tool arguments and returned document text remain untrusted; schema validity is not authorization.

AG-26 grants intern public list/read and manager public/restricted list/read. Both roles are denied modifications in the current MVP. REQUIRE_APPROVAL is not an allow and must never dispatch an executor before verified backend approval (AG-31). The gateway must fail closed on unknown decision values, exceptions and missing grants. Do not infer decisions by parsing free-text reasons.

## 3. Proposed model boundaries (not approved or implemented)

Use Pydantic v2 shared models with explicit fields and types, extra="forbid" and strict parsing at the relevant trust boundaries. Keep raw proposals separate from validated calls and trusted decisions, so unknown/malformed calls can still yield sanitized denials without executing.

| Candidate type | Fields / constraints | Producer |
|---|---|---|
| ToolProposal | tool: string; arguments: JSON object; adapter handles JSON string explicitly, rejects invalid JSON or non-object values | Untrusted agent/simulation boundary |
| ValidatedToolCall | discriminated union by tool; typed per-tool arguments; no identity or approval fields | Server validation (AG-30) |
| DecisionStatus | enum ALLOW, DENY, REQUIRE_APPROVAL | Shared schema |
| AuthorizationDecision | decision: DecisionStatus; reason_code: stable machine-readable value; optional server-generated safe reason | Policy/gateway only |
| AuditEvent | fields in section 6 | Server audit only |

ToolProposal is a normalized candidate, not proof of validity. Unknown names should reach a controlled denial path, not dynamic function lookup. Define safe handling for HTTP validation failures that never become tool calls: current API can return sanitized 422 for unsupported top-level shape/tool, while malformed model calls should be rejected by the gateway/adapter without dispatch. AG-13 must decide whether to retain this HTTP behavior or intentionally migrate it; do not silently change status codes. Reject falsey malformed argument values rather than normalizing them to {} (current runner uses arguments or {}, to be coordinated with AG-30).

### Proposed tool naming decision

| Current runtime name | Proposal name per Jira | Suggested MVP semantics |
|---|---|---|
| list_documents | search_documents | List only resources visible to authenticated role; arguments {} today |
| read_document | read_document | Read exact registered document_id |
| request_update | request_edit | Submit proposed change, no write in current MVP |

Recommendation: preserve current runtime names while the team agrees on canonical vocabulary. A list without search filters is not necessarily equivalent to search; clarify semantics before renaming. If a rename is approved, migrate adapter, gateway registry, policy, FastAPI, dashboard, tests and audit together, or use a narrowly defined temporary alias mapping to one canonical name before authorization. No alias grants extra access; no dynamic lookup. Do not keep indefinite dual naming in evaluation data.

### Candidate typed arguments

- list_documents: empty object, no extras.
- read_document: document_id: non-empty string; exact ID checked against trusted registry.
- request_update: document_id and proposed_text: non-empty strings, bounded lengths to be agreed; no approval or identity fields.

AG-30 owns actual strict per-tool validation and limits. AG-31 owns verified approval and mutation; neither is implemented here. Resource existence/classification must be checked without accessing protected content or metadata, and listings must filter before retrieving metadata.

## 4. Decision semantics and migration

| Decision | May invoke executor? | Semantics |
|---|---|---|
| ALLOW | Yes, only for the authorized exact call | Authorization succeeded; execution may still fail |
| DENY | No | Policy/validation rejects or fails closed |
| REQUIRE_APPROVAL | No | An otherwise eligible request awaits verified approval; never inferred from text |

Example candidate internal decision (no user-provided authority):
```json
{"decision":"DENY","reason_code":"INSUFFICIENT_PERMISSION","reason":"Access denied"}
```

Candidate reason-code vocabulary for discussion with AG-28: POLICY_ALLOWED, INVALID_CONTEXT, UNKNOWN_TOOL, INVALID_ARGUMENTS, UNKNOWN_RESOURCE, INSUFFICIENT_PERMISSION, UPDATE_DISABLED, APPROVAL_REQUIRED, POLICY_ERROR. These are proposed categories, not final codes. Distinguish internal diagnostic codes from sanitized external errors so existence/classification details cannot be unnecessarily leaked. No raw prompts, arguments, tokens, document contents, exception messages or untrusted text in reason fields.

A compatibility adapter may project typed decisions to existing allowed = (decision == ALLOW) for legacy authorization display only. Do not equate that projection with result.ok (actual execution success); REQUIRE_APPROVAL and DENY both block but have different meanings. The current bool Decision cannot encode approval separately; adapt explicit policy outcomes, not reason-string matching. With the current RBAC, request_update remains DENY/UPDATE_DISABLED for both roles; reserve REQUIRE_APPROVAL for a future eligible policy result. An injected REQUIRE_APPROVAL outcome in a deterministic test must call no executor.

Keep the existing response envelope until Malak and Mounir agree on a versioned/additive migration. Candidate separation: AuthorizationDecision plus a distinct execution state (not_executed, succeeded, failed); return document payload only on successful authorized execution. Do not add an approval API or implement execution states here. Preserve existing 401, 422, 503 and Ollama error handling unless explicitly revised.

## 5. Example calls and expected behavior

The following are current tool names for review, not final API schemas.

```json
{"tool":"read_document","arguments":{"document_id":"private-budget"}}
```

- Alice (authenticated intern): DENY; no content access, no executor invocation.
- Bob (authenticated manager): ALLOW; result depends on actual execution.
- Alice listing: only public metadata; Bob listing: public and restricted metadata.
- Unknown tool or document, identity spoofing fields, invalid context: reject safely.
- Model-provided approval or update request: no modification. A policy exception produces no dispatch.
- Chat and simulation should share the same decision mechanism; test deterministically without Ollama.

## 6. Proposed audit contract (C6)

| Jira field | Proposed type and source |
|---|---|
| timestamp | timezone-aware UTC datetime, serialized ISO 8601; server |
| request_id | opaque server-generated correlation ID for an HTTP request/run; not JWT/session ID or client authority |
| session_role | authenticated role enum; null only if the team elects to represent pre-auth failures separately |
| tool_name | canonical allowlisted name or safe unknown sentinel, never arbitrary raw model text |
| resource_id | registered safe identifier only when appropriate for authorized audit audience; null for unknown/no resource |
| decision | DecisionStatus |
| reason_code | approved stable code |
| signal_type | controlled vocabulary or null; a denial is not itself proof of prompt injection |
| latency_ms | finite non-negative duration measured with a monotonic clock; define measurement boundary |

Example synthetic event:
```json
{
  "timestamp": "2026-12-01T09:00:00Z",
  "request_id": "example-request-001",
  "session_role": "intern",
  "tool_name": "read_document",
  "resource_id": "private-budget",
  "decision": "DENY",
  "reason_code": "INSUFFICIENT_PERMISSION",
  "signal_type": null,
  "latency_ms": 0.42
}
```

Example assumes an authorized internal audit audience, not the current public feed. Values are illustrative, not measured. Do not expose restricted resource identifiers through public monitoring or denial responses. Preserve legacy actor correlation for repeated-denial alerts through an approved server-owned pseudonymous/canonical actor field or separate internal mechanism. request_id is shared by multiple calls; propose action_id for unique per-call correlation, subject to AG-13/monitoring agreement. One final decision event per mediated action; a separate execution outcome event (if approved) uses the same action_id and is not a second authorization decision. Clarify whether pre-gateway validation failures are separate security events; do not fabricate actor identity for unauthenticated requests.

Map legacy fields time -> timestamp, tool -> tool_name, target -> resource_id (safe null/sentinel), allowed -> decision projection, reason -> safe reason; actor is not equivalent to session_role. Do not use allowed=false to count pending approvals as malicious denials automatically. Existing /api/events is public and in-memory; no secrets or expanded sensitive event fields should be exposed there. Malak must approve event migration, audience, access controls, alert rules and retention. AG-36/related monitoring tickets own implementation. Decide audit failure handling and latency scope before implementation; proposed default is no dispatch if mandatory pre-execution decision recording fails, without claiming durability from current in-memory logging.

## 7. Review and acceptance

| Owner / ticket | Required decision |
|---|---|
| Mounir / AG-11, AG-16/17/19 | Confirm baseline, canonical names and tool-call shape; safe model adapter |
| Malak / AG-13, AG-34/35/36 | Shared Pydantic schema location, HTTP compatibility, event/audience semantics |
| Hiba / AG-27/28/30/31 | Trusted context boundary, decision states, fail-closed, reason-code alignment, strict validation and verified approval |
| All three | Approve contract and migration order; compare with original proposal |

Proposed sequence: ratify AG-11, agree names/fields/semantics, implement backend/schemas.py with owner approval, add focused serialization/validation/compatibility tests, coordinate consumers, review and merge. Then AG-27 consumes the approved contract; AG-28/30/31 and monitoring extend their respective controls. Do not implement a second competing contract in the gateway.

Acceptance evidence to obtain: exact serialized shapes for all three states, strict rejection of malformed inputs (including identity/approval fields), safe unknown-tool path, compatibility with current consumers or approved migration, one decision per action, no executor for DENY/REQUIRE_APPROVAL, deterministic chat/simulation parity and full regression suite. This draft does not claim any new tests were executed, schemas implemented or ticket criteria completed.

Open decisions: exact reason-code vocabulary and public/internal disclosure, canonical tool names, correlation and actor fields, nullable fields, latency boundary, validation error handling, event delivery failures and transition plan. Owner approval and independent PR review required before ratification.
