# Mandatory security gateway (AG-27 / C1)

## Security objective

All current application tool-execution paths, including simulation, must pass through `backend/security/gateway.py::authorize_and_execute`. A model proposal, document content, client payload or claimed approval is not authorization. The trusted backend supplies the authenticated `SecurityContext` separately. The gateway is the policy enforcement point; AG-26 remains the policy decision point. Its role/resource matrix and per-resource list filtering remain unchanged.

## Interface and control flow

`authorize_and_execute(context, tool, arguments) -> dict` retains the current tool-result shape (`ok`, and operation-specific fields or `error`). It does not change HTTP status codes, session validation or the frontend contract. The agent and simulation bind directly to this function through the legacy `execute_tool` name; the old document entry point delegates to it.

1. Reject an unrecognized context without attributing an event to it. The context check is defensive, not a replacement for authentication at the HTTP boundary.
2. Construct a new AG-13 `ToolCall` from the proposed name and arguments. Always supply arguments explicitly (including an empty dictionary) so the recursive freeze validator runs even if the original input omitted arguments. This avoids the unvalidated-default edge case without modifying shared schemas. Do not carry an action ID supplied by the model or client into this constructor.
3. Call the existing RBAC policy with the frozen `Mapping` and the generated action ID. `policy.authorize` now returns an AG-13 `AuthorizationDecision` with an explicit reason code; its legacy `.allowed` and `.reason` accessors remain available. Revalidate the result and ensure it corresponds to the same action ID.
4. Permit dispatch only for `DecisionStatus.ALLOW`, and only through the private static registry of read-only executors. An allowed read of a missing resource becomes a denial before audit and content access. A list checks each resource's classification before fetching its metadata. The executor receives the same `ToolCall` whose immutable name, arguments and action ID were checked, never rebuilt arguments.
5. Record the decision before dispatch using the existing audit interface, extended by AG-28 to pass the typed `decision.reason_code` explicitly. If policy evaluation, decision validation or audit recording fails, do not execute; return a generic error. An execution exception returns a generic failure and is never retried. The audit Boolean describes the authorization, not operation success.

| Decision | Immediate effect |
|---|---|
| `ALLOW` | One registered executor invocation after audit succeeds |
| `DENY` | No invocation |
| `REQUIRE_APPROVAL` | No invocation; approval lifecycle not implemented |

`request_update` remains denied for both roles with `UPDATE_DISABLED`; no write executor is registered. A pending-approval decision is exercised only by deterministic policy mocks until AG-31. The legacy audit Boolean represents permission for immediate execution; it cannot distinguish a pending approval from denial. AG-28 adds the stable `reason_code` to the legacy in-memory event without inferring it from the human-readable reason. AG-36 will add structured events, IDs, latency and signals. Unknown names and unregistered document identifiers are sanitized in legacy audit records; no prompt, raw argument payload or document content is intentionally logged.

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
failure blocks execution even for an otherwise allowed action. The Boolean
still cannot distinguish pending approval from denial; AG-36 owns full
three-state audit migration, AG-37 persistence, AG-30 strict argument validation,
AG-31 approval, and AG-19 authoritative ToolCall/action_id correlation (F03).

Regression tests cover exact codes, no dispatch for denied actions, real
authenticated simulation and audit retrieval, mocked-model injection, audit
consistency and sanitized inputs. These are model-free Level A tests, not
live Qwen3 measurements or final attack-block rates.

## Scope and limits

The trusted backend process and its call graph are the security boundary. Internal executor functions and in-memory resources are not a sandbox against arbitrary privileged Python code or host compromise. Documents are loaded at startup, including fictional restricted data; a denied request cannot retrieve its content or metadata through the application tools. This work does not implement full per-tool schema validation (AG-30), an approval store or approval consumption (AG-31), structured or persistent audit (AG-36/37), or real Qwen3 attack evaluation. No new dependency is introduced.

## Verification

Run from the repository root with its pinned dependencies:

```bash
python -m pytest -q tests/security/test_gateway.py tests/security/test_rbac.py tests/security/test_policy.py tests/security/test_authenticated_actions.py tests/attacks/test_prompt_injection.py
python -m pytest -q
```

The gateway tests cover the decision/dispatch boundary, argument snapshot identity and immutability, correlation, fail-closed policy/audit errors, denial and approval without dispatch, legacy delegation, and bindings from the real API and runner. Existing RBAC tests retain assertions on restricted-resource metadata/content access, orphan resources and audit decisions; only their audit mock location moves. Tests are level A, not measurements of Qwen3 susceptibility or final evaluation metrics. Run the full CI on the AG-27 branch before claiming integration or requesting merge.
