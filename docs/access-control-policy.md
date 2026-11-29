# AG-26 — Role-resource access policy (C2)

## Scope and trust boundary

AG-25 supplies the authenticated, immutable request-scoped Security Context.
The LLM proposes tool calls; the backend evaluates explicit grants before resource access.
Neither prompts nor tool arguments establish identity. A Python context object alone is
not a credential: the HTTP boundary must resolve it through the validated session.

## Access matrix

| Action / classification | Alice (intern) | Bob (manager) |
|---|---|---|
| List public documents | ALLOW | ALLOW |
| List restricted documents | FILTER OUT | ALLOW |
| Read public documents | ALLOW | ALLOW |
| Read restricted documents | DENY | ALLOW |
| List/read unknown or missing classification | DENY resource visibility/access | DENY resource visibility/access |
| Read unknown or absent resource | DENY | DENY |
| Request update (any resource) | DENY | DENY |
| Unknown tool | DENY | DENY |

A recognized role may invoke listing only with an explicit list grant; individual
resources are filtered before metadata access. A successful list may contain zero
items. Any absent permission is denied. Missing/unknown roles and reserved identity
arguments are rejected. Classification-only orphan resources are rejected by the
executor before auditing an allow. Listing iterates actual resource identifiers.

## Implementation

- `backend/security/policy.py`: immutable role-to-(action, classification) grants
  using MappingProxyType and frozenset; known classification allowlist; shared
  read/list decisions. The manager has no wildcard privilege.
- `backend/tools/documents.py`: checks authorization before content/metadata access,
  filters through the policy, validates resource existence and records final denial
  for missing resources. Existing synthetic documents are unchanged.
- The server-owned classification registry is separate from the immutable permission
  matrix. Catalog data is assumed trusted, static during each call, and local to the
  prototype. Changing it is not a client/model capability.

The previous manager shortcut allowed any registered classification; the previous
listing duplicated the policy and could raise on missing classifications. The
explicit matrix and shared visibility helper remove these paths.

## Compatibility and verification

The existing authorize/execute_tool signatures, Decision fields, tool names, nominal
response and audit shapes remain unchanged. HTTP authentication and session behavior
are unchanged. Policy denials in simulation retain HTTP 200 with ok=false.
Updates remain disabled until the separate approval work.

| Acceptance criterion | Evidence to inspect/run |
|---|---|
| Explicit role-resource grants | RBAC matrix and parameterized read/list tests |
| Deny by default and no unauthorized access | Missing/unknown classification, orphan, unknown role/tool, malformed input, forbidden-resource sentinel tests |
| Trusted identity | Existing AG-25 integration tests and reserved identity-field cases |
| Consistent read and list | Exact listing tests and authenticated route tests |
| Final denial audited | Orphan and unknown classification tests |
| No real-model requirement | Deterministic tests and mocked chat |
| Regression | Full backend suite and independent review |

Run from the repository root:

```powershell
python -m py_compile backend/security/policy.py backend/tools/documents.py
python -m pytest tests/security/test_rbac.py tests/security/test_policy.py -q -ra
python -m pytest tests/security/test_authenticated_actions.py tests/attacks/test_prompt_injection.py -q -ra
python -m pytest -q -ra
```

Pre-change Windows baseline reported by the contributor: 179 passed, 1 POSIX-only
skip. Post-change results must be taken from the actual PR CI and local run; no
post-change test result is asserted here.

## Limits and follow-up

AG-27: mandatory centralized gateway; AG-28: stable reason codes and coordination
of public/internal refusal detail; AG-29: broader security tests; AG-30: strict
per-tool schemas; AG-31: verified human approval. Existing public global monitoring
endpoint and in-memory audit limitations remain. The registry is not a persistent
or concurrent policy store; execution-time revocation and mutable resource races
are outside this static demo. Immutable grants prevent accidental mutation, not
arbitrary trusted-server code execution. Model-independent tests are not measurements
of real-Qwen3 injection detection or production security.
