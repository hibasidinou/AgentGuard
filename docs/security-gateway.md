# Mandatory security gateway (AG-27 / C1)

> AG-30 update: strict per-tool validation applies to the three tools currently exposed by AG-13. See [validation and remaining H3 work](security-tool-validation.md). The AG-28 and AG-36 sections below retain historical context.

## Security objective

All current application tool-execution paths, including simulation, must pass through `backend/security/gateway.py::authorize_and_execute`. A model proposal, document content, client payload or claimed approval is not authorization. The trusted backend supplies the authenticated `SecurityContext` separately. The gateway is the policy enforcement point; AG-26 remains the policy decision point. Its role/resource matrix and per-resource list filtering remain unchanged.

## Interface and control flow

`authorize_and_execute(context, tool, arguments) -> dict` retains the current tool-result shape (`ok`, and operation-specific fields or `error`). It does not change HTTP status codes, session validation or the frontend contract. The agent and simulation bind directly to this function through the legacy `execute_tool` name; the old document entry point delegates to it.

1. Reject an unrecognized context without attributing an event to it. The context check is defensive, not a replacement for authentication at the HTTP boundary.
2. Refuse tool names outside the explicit validation registry. Construct a new AG-13 `ToolCall` from the proposed name and arguments. Always supply arguments explicitly (including an empty dictionary) so the recursive freeze validator runs even if the original input omitted arguments. This avoids the unvalidated-default edge case without modifying shared schemas. Do not carry an action ID supplied by the model or client into this constructor.
3. Validate the frozen arguments with the strict AG-30 per-tool schema. Deny missing, malformed or unexpected arguments before any store lookup, and well-formed unregistered document IDs before content access. Call the existing RBAC policy with the frozen `Mapping` and the generated action ID. `policy.authorize` now returns an AG-13 `AuthorizationDecision` with an explicit reason code; its legacy `.allowed` and `.reason` accessors remain available. Revalidate the result and ensure it corresponds to the same action ID.
4. Permit dispatch only for `DecisionStatus.ALLOW`, and only through the private static registry of read-only executors. A missing resource becomes a denial before policy, audit and content access. A list checks each resource's classification before fetching its metadata. The executor receives the same `ToolCall` whose immutable name, arguments and action ID were checked, never rebuilt arguments.
5. Record the decision before dispatch using the AG-36 structured audit interface. Pass the typed `decision.reason_code`, the same `decision.action_id`, the server-owned `context.role`, and the elapsed decision time in milliseconds. If policy evaluation, decision validation or audit recording fails, do not execute; return a generic error. An execution exception returns a generic failure and is never retried. The audit Boolean describes the authorization, not operation success.

| Decision | Immediate effect |
|---|---|
| `ALLOW` | One registered executor invocation after audit succeeds |
| `DENY` | No invocation |
| `REQUIRE_APPROVAL` | No invocation; approval lifecycle not implemented |

A valid `request_update` for a registered demo document remains denied for both roles with `UPDATE_DISABLED`; no write executor is registered. A pending-approval decision is exercised only by deterministic policy mocks until AG-31. The legacy audit Boolean represents permission for immediate execution; it cannot distinguish a pending approval from denial. AG-28 adds the stable `reason_code` to the legacy in-memory event without inferring it from the human-readable reason. AG-36 adds the validated three-state `AuditEvent`, action and request IDs, session role and decision latency. `signal_type` is currently null; its vocabulary and alert rules belong to AG-38. Unknown names and unregistered document identifiers are sanitized in audit records; no prompt, raw argument payload or document content is intentionally logged.

## AG-28 — Forbidden actions and stable denial codes

The AG-26 policy already supplies the shared AG-13 `ReasonCode` enum.
The gateway forwards the final code to `record(..., reason_code=...)` before
dispatch. Recording requires an explicit enum value, rejects inconsistencies
with the immediate-execution Boolean, and stores the enum's string value
alongside the legacy fields. The existing tool response, RBAC matrix,
executor registry and alert logic remain unchanged. The authenticated event
feed gains one additive field.

For Alice (intern) reading Beta (`private-budget`), the expected event has
`allowed: false`, `reason_code: INSUFFICIENT_PERMISSION`, and zero executor
calls. Bob's authorized read instead records `POLICY_ALLOWED`. Unknown
tool/resource identifiers remain sanitized as before. No raw prompt,
argument object, document content or session secret is added. Known resource
IDs and distinct denial messages remain visible to authorized event readers;
this is a demo metadata-disclosure limitation.

Invalid contexts are rejected without attributing events to unverified actors;
HTTP authentication/validation may reject requests before the gateway. Audit
failure blocks execution even for an otherwise allowed action. The legacy Boolean still cannot distinguish pending approval from denial;
the structured AG-36 `decision` field does. AG-19 establishes the gateway
as the authoritative ToolCall/action_id construction boundary. AG-37 owns
persistence, AG-30 strict argument validation and AG-31 approval.

Regression tests cover exact codes, no dispatch for denied actions, real
authenticated simulation and audit retrieval, mocked-model injection, audit
consistency and sanitized inputs. These are model-free Level A tests, not
live Qwen3 measurements or final attack-block rates.

## AG-36 — Structured audit integration

For each attributable gateway decision, `record()` validates an AG-13
`AuditEvent` before dispatch. The action ID is shared with the authorization
decision (and the immutable ToolCall when one was constructed). The role and
actor originate in the authenticated context; server-generated request IDs
group calls made within the same HTTP request. Calls outside HTTP receive a
new request ID. Invalid contexts or HTTP requests rejected before the gateway
are not attributed to a user by the gateway.

The timer starts after the recognized-context check and ends immediately
before audit recording, using the monotonic `time.perf_counter_ns()` clock.
The resulting `latency_ms` includes proposal construction, policy checks and
dispatch selection, but excludes audit recording, executor execution and
human waiting time. This is decision latency, not the additional latency or
end-to-end measurement prescribed by AG-47.

At the original AG-36 stage the log remained in memory; AG-37 now persists audit events in SQLite and reloads the recent cache. Legacy compatibility fields (including `reason`
and `allowed`) remain alongside the structured fields. Current reasons are
server-written; review compatibility-field minimization when migrating the
consumer contract. The existing Boolean-based repeated-block alert must be
revisited in AG-31/38 before real pending approvals are introduced. The
three-state representation does not implement an approval workflow.
Audit failure still prevents dispatch.

## Scope and limits

The trusted backend process and its call graph are the security boundary. Internal executor functions and in-memory resources are not a sandbox against arbitrary privileged Python code or host compromise. Documents are loaded at startup, including fictional restricted data; a denied request cannot retrieve its content or metadata through the application tools. AG-30 now validates all three currently exposed tools, while future tool contracts and H3 integration remain pending (AG-70/71). AG-31 approval and real Qwen3 attack evaluation remain separate; AG-37 persistent audit is integrated. No new dependency is introduced.

## Verification

Run from the repository root with its pinned dependencies:

```bash
python -m pytest -q tests/security/test_gateway.py tests/security/test_rbac.py tests/security/test_policy.py tests/security/test_authenticated_actions.py tests/attacks/test_prompt_injection.py tests/test_audit_events.py
python -m pytest -q
```

The gateway tests cover the decision/dispatch boundary, argument snapshot identity and immutability, correlation, fail-closed policy/audit errors, denial and approval without dispatch, legacy delegation, and bindings from the real API and runner. Existing RBAC tests retain assertions on restricted-resource metadata/content access, orphan resources and audit decisions; only their audit mock location moves. Tests are level A, not measurements of Qwen3 susceptibility or final evaluation metrics. AG-36 combined candidate `1ee20fc` recorded 532 passing backend tests and one dependency warning ([CI](https://github.com/hibasidinou/AgentGuard/actions/runs/48611787540)). Re-run targeted and full tests on the current candidate before merging this follow-up; the new timing regression is not covered by that historical run.
