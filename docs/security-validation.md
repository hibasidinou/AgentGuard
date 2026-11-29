# AG-67 — Security validation of AG-25

**Status:** AG-67 local automated validation completed on the reviewed implementation; browser scenarios reported successful, Windows ACL inspection satisfactory and preliminary HEAD-history secret review completed. Browser revision provenance, final diff/staging review, new CI and PR review remain pending. This record is not a closure decision.

## 1. Scope and revision baseline

[AG-25](https://mounirmerghich004.atlassian.net/browse/AG-25) authenticates AgentGuard users, not Qwen. [AG-67](https://mounirmerghich004.atlassian.net/browse/AG-67) consolidates model-independent unit and HTTP security tests, documents the threat model and limitations, and prepares the single parent PR. The project is a local academic prototype using fictional data only.

- Shared branch: `AG-25-backend-user-sessions`; PR target: `main`.
- Reviewed implementation: [`906fc3a68d88c176dc3b6c730015ac947b463b8b`](https://github.com/hibasidinou/AgentGuard/commit/906fc3a68d88c176dc3b6c730015ac947b463b8b).
- Reviewed base: `05960ffdae867c5ba48eddac07b29157d1a31366`; [comparison](https://github.com/hibasidinou/AgentGuard/compare/05960ff...906fc3a) showed five commits ahead, zero behind and 36 changed files. Recheck before opening the PR.
- Jira read on 2026-11-28: AG-63 through AG-66 are marked done; AG-25 and AG-67 remain To Do. AG-25 blocks AG-26. Jira status alone does not prove integration.
- AG-67 documentation changes are prepared against this revision only; no new runtime functionality, dependency, workflow or API change is proposed. The original detailed proposal PDF was not available for direct inspection; scientific alignment is limited to Jira, repository documentation and the available project instructions.

| Contribution | Commit | Deliverable |
| --- | --- | --- |
| AG-63 | `4d4ffd8`, `661d48c` | Local configuration, SQLite users, Argon2id, explicit provisioning |
| AG-64 | `d99e552` | Signed and revocable sessions |
| AG-65 | `bb33a90` | Immutable request-scoped Security Context |
| AG-66 | `906fc3a` | Authenticated API, existing policy integration and browser session lifecycle |
| AG-67 | Uncommitted documentation | Evidence consolidation and local validation; final publication and PR preparation pending |

## 2. Implemented security architecture

```mermaid
flowchart TD
    U[Browser / API client] -->|Credentials at login| L[FastAPI login]
    L --> S[SessionStore / UserStore]
    S --> D[(SQLite users and sessions)]
    L -->|Signed JWT| U
    U -->|Bearer JWT + business payload| A[FastAPI authentication boundary]
    A --> V[Validate signature, claims and live session]
    V --> D
    V -->|Invalid or unavailable| F[Reject request]
    V -->|Valid session and active user| C[Immutable Security Context]
    C --> R[Chat runner]
    C --> T[Simulation endpoint]
    R <-->|Prompt, model messages, tool proposals| M[Local Qwen / Ollama]
    R --> E[execute_tool with trusted context]
    T --> E
    E --> P[authorize: deterministic policy]
    P -->|Allow| X[Fictional documents]
    P -->|Deny| N[No forbidden resource access]
    E --> J[In-memory audit of decisions]
```

The client and model cannot supply the authoritative identity. FastAPI resolves the bearer through the server-owned store; the current role is read from SQLite and passed separately from the prompt and tool arguments. Invalid session requests stop before the action handler. The context is immutable under normal application use, but is not itself cryptographic proof of provenance; trusted backend construction is essential.

Passwords are hashed with Argon2id (19 MiB, two iterations, parallelism one, random salt). Provisioning explicitly creates Alice (`intern`) and Bob (`manager`), without public registration, a default password or overwriting existing accounts. JWTs use HS256 with a configured random key (minimum 32 UTF-8 bytes), required issuer/audience/subject/session ID/issued-at/expiry claims, and a matching live database record. The default TTL is 1,800 seconds. Raw JWTs are not stored in SQLite. Logout revokes the presented session for subsequent validation. JWTs are signed, not encrypted. A stateless JWT alone would not give the chosen server-side revocation behavior; opaque tokens are an alternative but would change the established contract.

The browser keeps its bearer in closure memory, not persistent storage; uses explicit Authorization headers and no ambient cookies; clears local state on logout, expiry or reload; and suppresses stale results through cancellation and a generation counter. A role displayed in React is not an authorization decision. Loopback HTTP only; CORS is limited to the two documented local frontend origins and is not authentication. Classic cookie-based CSRF is not the chosen transport's main threat; active XSS and stolen bearer replay remain relevant. See [integration](auth-integration.md), [sessions](auth-sessions.md), [context](security-context.md) and [architecture](architecture.md) for exact contracts.

### Current policy (not the full AG-26 matrix)

| Action | Alice / intern | Bob / manager |
| --- | --- | --- |
| List public documents | Allow | Allow |
| Include restricted document in listing | Filter out | Allow |
| Read public document | Allow | Allow |
| Read restricted document | Deny | Allow |
| Request update | Deny | Deny |
| Unknown tool or reserved top-level identity argument | Deny | Deny |

A business denial is returned as `ok:false` in HTTP 200 for a processed simulation. Invalid authentication returns 401; invalid request schemas return 422 (malformed JSON can fail before authentication); authentication storage failure returns 503. These must not be confused with a successful authorization decision.

## 3. Parent acceptance criteria

The following labels A1–A5 paraphrase the five acceptance criteria in AG-25; C01–C28 below are local traceability identifiers, not the project's scientific C1–C6 controls.

| Parent criterion | Traceability | Current assessment |
| --- | --- | --- |
| A1 — Alice/Bob roles, no plaintext password or committed secret | C01–C04, C26 | Partial: local role/hash tests passed; preliminary HEAD-history audit satisfactory; final publication review pending |
| A2 — No prompt, tool argument or forged JSON can change identity/role | C12–C14, C18 | Verified at reviewed baseline and local rerun for covered cases |
| A3 — Reject bad credentials and invalid sessions; logout invalidates session | C05–C11, C20–C21 | Verified at reviewed baseline and local rerun for covered cases |
| A4 — Both action routes use verified identity; existing policy compatible with AG-26 | C15–C19 | Backend tests passed locally; browser checks reported successful, revision provenance pending; full AG-26 is separate |
| A5 — Relevant tests and pytest local/CI, documentation and reviewed PR before merge | C22–C28 | Partial: local suites/build passed; final evidence review, CI, PR and merge pending |

### Traceability matrix

**V** = verified for the reviewed baseline by implementation inspection and identified tests, supported by historical CI and, where applicable, the AG-67 local rerun; **P** = partial (a final proof or check remains); **N** = not validated. `CI16` means the historical AG-66 CI run; `J66` means the contributor's Jira AG-66 report; `L67` means the contributor's AG-67 local evidence in section 5. These labels do not imply new CI or PR approval. Paths under `auth/` mean `backend/security/auth/`; Python test files below are under `tests/security/` unless otherwise specified.

| ID | Jira | Requirement | Risk addressed | Implementation file | Mechanism | Existing test / check | Evidence | Status | Remaining action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| C01 | AG-63/66 | Alice/Bob authenticate | Credential bypass | `auth/users.py`, `auth/routes.py` | `authenticate`, `login`, `me` | `test_users.py::test_persistence_and_server_roles`; `test_auth_api.py::test_login_me_and_probe`, `test_generic_bad_credentials` | CI16 + L67 | V | Local rerun passed |
| C02 | AG-63 | Server-owned roles | Privilege escalation | `auth/users.py` | `_DEMO_ROLES`, DB constraints | `test_users.py::test_duplicate_and_invalid_role_rejected_at_database`, `test_role_mismatch_fails_without_overwriting` | CI16 + L67 | V | Local rerun passed |
| C03 | AG-63 | Secure password hashing | Password disclosure | `auth/passwords.py`, `auth/users.py` | `hash_password`, `verify_password`, safe projection | `test_passwords.py::test_argon2id_random_salts_and_verification`; `test_users.py::test_persistence_and_server_roles` | CI16 + L67 | V | Local rerun passed |
| C04 | AG-63/64 | Secrets outside Git | Credential/key disclosure | `.gitignore`, `.env.example`, `auth/sessions.py` | Ignored local files, empty template, required key | `test_sessions.py::test_missing_secret`; configuration inspection | CI16 + L67 preliminary audit | P | Final publication diff review (C26) |
| C05 | AG-64 | JWT signature and algorithm | Forgery | `auth/sessions.py` | `_claims`, HS256 allowlist | `test_sessions.py::test_wrong_key`, `test_unsigned`, `test_disallowed_signed_algorithm`, `test_missing_required_claim` | CI16 + L67 | V | Local rerun passed |
| C06 | AG-64 | JWT expiry | Stale token use | `auth/sessions.py` | `_claims` | `test_sessions.py::test_expiry` | CI16 + L67 | V | Local rerun passed |
| C07 | AG-64 | Server session expiry | Expired DB session use | `auth/sessions.py` | `validate` | `test_sessions.py::test_server_expiry` | CI16 + L67 | V | Local rerun passed |
| C08 | AG-64/66 | Logout revocation | Token reuse after logout | `auth/sessions.py`, `auth/routes.py` | `logout` | `test_sessions.py::test_persistence_and_logout`; `test_auth_api.py::test_logout_revokes_only_presented_session` | CI16 + L67 | V | Local rerun passed |
| C09 | AG-64 | Inactive accounts rejected | Disabled account access | `auth/sessions.py` | Active-user join in `validate` | `test_sessions.py::test_disabled_user` | CI16 + L67 | V | Local rerun passed |
| C10 | AG-64 | Unknown or mismatched session rejected | Fabricated session | `auth/sessions.py` | Exact DB session/owner/claim match | `test_sessions.py::test_signed_but_invalid`; `test_security_context.py::test_unknown_session` | CI16 + L67 | V | Local rerun passed |
| C11 | AG-64 | Tampered token rejected | Signature bypass | `auth/sessions.py` | `_claims` | `test_sessions.py::test_signature_tampering` | CI16 + L67 | V | Local rerun passed |
| C12 | AG-66 | Reject forged body identity | Impersonation | `backend/main.py` | Strict `ChatRequest` / `SimulateRequest` | `test_authenticated_actions.py::test_forged_identity_body_rejected` | CI16 + L67 | V | Local rerun passed |
| C13 | AG-65/66 | Role cannot be chosen by claims/client | Privilege escalation | `auth/context.py`, `auth/sessions.py` | `resolve_security_context`, live role lookup | `test_security_context.py::test_extra_claims_ignored`; `test_authenticated_actions.py::test_demotion_applies_to_read_and_list_without_new_login` | CI16 + L67 | V | Local rerun passed |
| C14 | AG-65 | Immutable trusted context | Identity mutation | `auth/context.py` | Frozen/slotted `SecurityContext` | `test_security_context.py::test_fields_frozen`, `test_no_mutable_alias_or_extra_attribute` | CI16 + L67 | V | Local rerun passed |
| C15 | AG-66 | Protect `/api/chat` | Unauthenticated agent execution | `backend/main.py`, `auth/http.py` | `AuthenticatedContext`, `chat` | `test_authenticated_actions.py::test_authentication_failure_prevents_real_action` (chat cases) | CI16 + L67 | V | Local rerun passed |
| C16 | AG-66 | Protect `/api/simulate` | Unauthenticated tool execution | `backend/main.py`, `auth/http.py` | `AuthenticatedContext`, `simulate` | Same parameterized test (simulate cases) | CI16 + L67 | V | Local rerun passed |
| C17 | AG-65/66 | Preserve existing policy | Access-control regression | `backend/security/policy.py`, `backend/tools/documents.py` | `authorize`, `execute_tool` | `test_security_context.py::test_authenticated_policy_compatibility`; `test_authenticated_actions.py::test_simulation_uses_authenticated_context`; `test_policy.py` | CI16 + L67 | V | Local rerun passed; AG-26 owns full matrix |
| C18 | AG-66 | Prompt/tool identity cannot override context | Injection-driven escalation | `backend/agent/runner.py`, `backend/security/policy.py` | Separate context; reserved identity arguments | `test_authenticated_actions.py::test_model_proposes_tool_but_context_controls_execution`, `test_nested_tool_identity_cannot_override_context`; `tests/attacks/test_prompt_injection.py` | CI16 + L67 (mocked/model-free) | V | Local rerun passed; real-model effectiveness not claimed |
| C19 | AG-66 | Browser session isolation | Cross-account data leakage | `frontend/src/session.js`, `frontend/src/App.jsx` | Reset, generation, abort, keyed dashboard | `frontend/tests/session.test.js`: late Bob chat, late 401, late events, expiry and reload cases | J66 + L67: 31 tests, build and 11 reported browser checks | P | Confirm running backend revision; persistent-storage inspection not separately recorded |
| C20 | AG-66 | Sanitized expected errors | Credential leakage | `auth/http.py`, `auth/routes.py`, `backend/main.py` | Generic 401/422/503, no-store | `test_auth_api.py::test_login_validation_does_not_echo_credentials`, `test_sqlite_failure_sanitized`; `test_authenticated_actions.py::test_ollama_error_sanitized` | CI16 + L67 | V | Local rerun passed |
| C21 | AG-66 | Fail closed at auth boundary | Execution on invalid state | `auth/http.py`, `backend/main.py` | `initialize_auth`, `require_security_context` | `test_authenticated_actions.py::test_actual_app_startup_fails_closed`, `test_authentication_failure_prevents_real_action` | CI16 + L67 | V | Local rerun passed |
| C22 | AG-67 | Documentation and traceability | Unreproducible claims | `docs/auth-integration.md`, this file | Revision/evidence and risk record | Review diff and cross-links | L67: documentation patch applied locally; evidence update prepared | P | Review final document and exact diff |
| C23 | AG-67 | Model-independent automated tests | Non-reproducible validation | `tests/security/`, `tests/attacks/` | Temporary DB, generated secrets, mocked model responses | `python -m pytest -q` | CI16: 180 passed; L67: 179 passed, 1 platform skip | V | Local rerun passed |
| C24 | AG-67 | CI for reviewed revision | Integration regression | `.github/workflows/ci.yml` | `backend-tests`, Python 3.11 | CI16 log | CI16: success | V | Verify CI of final AG-67 SHA and PR |
| C25 | AG-67 | Final local execution | Environment regression | Backend/frontend tests, Vite | Targeted/full suites and build | Section 5 | L67: local suites/build passed; browser reported; ACL inspected | P | Confirm browser revision; record environment limitations |
| C26 | AG-67 | Final secret/artifact audit | Accidental disclosure | Tracked diff and Git history | Explicit staging, exclusions, secret search | Section 6 | L67: tracked paths and HEAD-history search satisfactory; candidate references reviewed | P | Review new document and exact staged diff; scanner deferred |
| C27 | AG-67/25 | Single PR and peer review | Unreviewed changes | GitHub branch/PR | Required independent review | PR URL, approval and checks | No AG-25 PR in prior audit | N | Create only after authorization; obtain review |
| C28 | AG-25 | Merge under branch rules | Uncontrolled integration | GitHub `main` | Protected branch, required checks | Merge record | Not merged in reviewed baseline | N | Recheck rules; teammate merges after approval |

Baseline assessment: 21 V, 5 P, 2 N. This is a traceability summary, not a security effectiveness percentage or a project-completion percentage. No new test is proposed solely to increase test counts; add a focused regression test if final validation exposes a gap.

## 4. Evidence ledger (historical versus current)

| Evidence | Revision / environment | Result | Provenance and limitations |
| --- | --- | --- | --- |
| Reconstructed AG-66 candidate audit | Python 3.13.5; Node 22.16.0 | 180 Python and 31 Node passed; five loopback HTTP checks | Recorded in original [integration document](auth-integration.md); not the Windows checkout, not browser E2E; Vite was unavailable in that audit environment |
| AG-66 Windows validation (J66) | Reported for `906fc3a` | 179 Python passed, 1 skipped; 31 Node passed; Vite build and browser smoke reported successful | [Jira comment 10027](https://mounirmerghich004.atlassian.net/browse/AG-66?focusedCommentId=10027), dated 2026-11-27; contributor report, not independently reproduced here |
| AG-66 GitHub Actions (CI16) | `906fc3a68d88c176dc3b6c730015ac947b463b8b`, Ubuntu, Python 3.11.18 | 180 passed, 1 warning, 13.55 s, success | [Run #16](https://github.com/hibasidinou/AgentGuard/actions/runs/46052825282), [backend-tests job](https://github.com/hibasidinou/AgentGuard/actions/runs/46052825282/job/140688086969); logs reviewed; no frontend CI |
| AG-67 local Git preflight | Same implementation SHA; Windows Git 2.54.0, Python 3.13.13, Node 24.21.0, npm 11.19.0 | Local/remote SHA matched; no tracked edits/staging; `git diff --check 05960ff...HEAD` exit 0 | Contributor command output; not a functional test |
| AG-67 local validation (L67) | Reviewed runtime SHA `906fc3a`; documentation-only working-tree changes | 179 Python passed, 1 skipped; 31 Node passed; Vite build passed; 11 browser checks reported | Contributor command output and manual report, 2026-11-29; see section 5 for provenance and limitations. Final commit CI pending. |

The Windows skip is `test_users.py::test_owner_only_permissions_on_new_database`: POSIX file mode does not describe Windows ACLs. It is not evidence that NTFS permissions are secure. The historical CI warning is a TestClient deprecation warning; record any new warning separately. CI currently runs only backend pytest under Python 3.11. Frontend lockfile/build CI and SAST/SCA/secret scanning enhancements are separate proposals, not implemented in AG-67.

## 5. Reproduction and final validation

Run from the repository root in Windows PowerShell, using the intended Python environment and already installed dependencies. If dependencies are missing, follow the root README and coordinate before changing the environment or lockfile. Do not use real credentials, start Ollama for deterministic tests, or expose the service outside loopback.

```powershell
git rev-parse HEAD
git status --short --branch
python --version
node --version
npm --version
python -m pytest tests/security tests/attacks -q -rs
# Record exit code immediately after each command.
python -m pytest -q -rs
Push-Location frontend
try {
    npm test
    npm run build
} finally { Pop-Location }
```

Record each exit code and the actual summary separately. Do not install frontend dependencies if the existing installation suffices; do not stage or change the local lockfile as part of this documentation ticket. The focused tests and full suite overlap intentionally: the former localize failures, the latter catch regressions. Node tests exercise the controller with mocked HTTP and clock, not a real browser. Vite compilation is a build check, not a security proof.

For focused browser validation, follow the [root README](../README.md) and [frontend README](../frontend/README.md) with existing fictional accounts and local backend/frontend. Check bad credentials, Alice public allow/private deny, Bob private allow, logout and account switch with no old result/prompt, refresh requiring login, and absence of the bearer in persistent browser storage. Do not expose token values, password fields or Authorization headers in evidence. HTTP tests already cover anonymous/revoked credentials on both real action routes; real Qwen experiments are separate from this deterministic gate. If the environment is unavailable, mark the relevant browser check NOT RUN rather than inferring success.

For Windows storage permissions, inspect the actual configured database file and its parent using `Get-Acl -LiteralPath <database-path>` and/or `icacls` in read-only mode. Check the effective users/groups with access, inherited rules and any unintended broad permissions; do not share personal account names or database contents. Do not change ACLs without coordination. The result is environment-specific and does not establish a portable Windows permissions guarantee.

### AG-67 local evidence (2026-11-29)

| Check | Revision / environment | Result / exit code | Evidence reference |
| --- | --- | --- | --- |
| Targeted security/attack pytest | Windows, Python 3.13.13, pytest 9.0.3 | 179 passed, 1 POSIX skip across seven groups; all exit 0 | Contributor output: AG-63 27+1 skip; AG-64 35; AG-65 30; auth API 37; actions 42; policy 6; attacks 2 |
| Full pytest, skips and warnings | Same environment and implementation SHA | 179 passed, 1 skipped, 19.08 s; exit 0; no warning reported in summary | Contributor `python -m pytest -q -ra` output; overlaps targeted tests |
| Frontend Node tests | Node 24.21.0, npm 11.19.0 | 31 passed, 0 failed/skipped, 293.88 ms; exit 0 | Contributor `npm test` output; mocked HTTP/clock, not browser E2E |
| Vite build | Vite 6.4.6 | 25 modules transformed, 1.23 s; exit 0 | Contributor `npm run build` output; existing dependencies |
| Focused browser smoke | Local browser and loopback service; exact running backend revision unconfirmed | 11/11 scenarios reported successful | Contributor manual report and monitoring table; port 8000 was occupied on attempted startup, so backend restart/provenance must be confirmed |
| Windows database ACL assessment | Configured/default `data/agentguard.db` and parent | Satisfactory read-only inspection | Contributor `icacls` and owner output: SYSTEM, Administrators and Owner Rights full control; no broad group entry observed; database owner is local user |
| Preliminary Git/secret audit | HEAD and ancestors, tracked paths and local ignore rules | No matching sensitive file path or real secret identified in reviewed candidates | Contributor filename-only search and candidate review; exact final docs/staged diff pending; no specialized scanner |
| Final commit CI / PR checks | Pending | NOT RUN | Pending |
| Peer review and merge | Pending | NOT DONE | Pending |

The two automated suites yield 210 distinct successful tests (179 Python + 31 JavaScript) and one platform-specific skip; do not add the targeted reruns to this count. Argon2-cffi 25.1.0 and PyJWT 2.13.0 match the required pins. `pip check` reported unrelated global Roboflow dependency conflicts (missing opencv-python-headless and incompatible idna); the environment was not modified and all AgentGuard tests passed. A dedicated virtual environment is recommended for reproducibility; this is not a clean-environment verification.

Browser scenarios B01–B11 reported success: anonymous login screen, wrong credentials, Alice identity, public allow, private deny, logout, Bob identity, private allow, account-switch isolation, reload requiring login and monitoring. The reported monitoring table shows Alice denied `private-budget`, Bob allowed it, and both allowed `public-injected`. Reading an injected public document is not executing its instructions, and does not establish real-Qwen effectiveness. The two observed Alice denials are below the three-denial alert threshold. No separate inspection of persistent browser storage or effective access from a different Windows account was reported. Confirm the actual backend revision and database configuration before treating browser/ACL evidence as tied to the same running process.

## 6. Git and secret audit gate

Inspect the working tree and exact staged diff before committing. The only planned files are `docs/auth-integration.md` and `docs/security-validation.md`. Do not stage `AGENTS.md`, the local `frontend/package-lock.json`, credentials, `.env`, SQLite databases/sidecars, generated output or personal files. Preserve the existing stash; never use broad `git add .`, destructive resets or force pushes.

Check `git status --short --branch`, `git diff --check`, `git diff --stat`, `git diff --cached --check`, `git diff --cached --stat`, `git ls-files`, `git ls-files --others --exclude-standard`, `git status --short --ignored` and the relevant commit history. Inspect exact changes locally; do not paste sensitive matches. Check whether local secret/database paths are correctly ignored. A search of current tracked files is not a Git history scan: inspect the five contribution commits and, where possible, run an approved history-aware secret scanner over the intended repository history. Record coverage, false positives (synthetic test fixtures and placeholders), tool/command and remaining limitations. Do not claim a clean full history if only current files or the contribution range were searched. If a real secret is found, stop publication and coordinate revocation/rotation and remediation; history rewriting is a separate team decision.

### Preliminary audit outcome (L67)

`git check-ignore -v` confirmed `.env`, `.env.local`, the database and WAL/SHM/journal sidecars are ignored; `.env.example` remains tracked. Filename filters on `git ls-files` and `git log HEAD --format= --name-only` produced no sensitive path matches (excluding the template). `git rev-list HEAD` with case-insensitive `git grep -I -l -E` completed; searched references to JWT configuration, password hashes, API/signing keys and JWT-like strings. Candidate files appeared in four contribution revisions; reviewed references were empty configuration, generation instructions, code identifiers and synthetic/random test fixtures. No real secret was identified in the reviewed matches. The historical commit patches and current candidate blobs support this assessment; this is a targeted manual review, not an exhaustive scanner or a scan of all refs, stash, ignored files or arbitrary encoded secrets. Do not disclose local secrets when checking these. The final documentation diff (including the untracked validation file), explicit staging and staged-diff review remain required before commit.

## 7. Threat model, limitations and ownership

Assets: identity/role integrity, fictional restricted documents, bearer/signing key confidentiality, session validity, audit metadata and browser isolation. Untrusted: HTTP payloads, prompts, retrieved documents, model output, tool arguments and stale browser responses. Trusted: controlled backend call graph, host/process, SQLite, signing key and configured local service. Compromise of the host or arbitrary backend code is outside the prototype's trust assumption. No real data or external network deployment is supported.

| Threat / residual risk | Mitigation implemented | Remaining limitation / owner |
| --- | --- | --- |
| Impersonation and privilege escalation | Strict request schemas, validated session, current role, independent policy | Full role/resource matrix and deny-by-default contract: AG-26 |
| Token theft/replay or key compromise | Signature, exact live session match, expiry and revocation | Stolen active bearer replay, key rotation, HTTPS for nonlocal use; future hardening |
| Revocation/demotion during an ongoing action | Fresh context for each new request | Existing context is a snapshot; consider revalidation at sensitive execution in AG-27 |
| Prompt injection / malformed proposals | Context separate from model; known tool/ID checks, deny before resource access | Model may hallucinate; arbitrary model output can fail; strict tool schemas AG-30; no real-model detection or effectiveness claim |
| Unauthorized updates or false approval | All updates denied in current MVP | Verified approval state and execution: AG-31; final interposition AG-27 |
| Browser leakage / XSS | Memory-only bearer, no-store, reset and generation guard | Active XSS can use the session; browser abort does not cancel server work; reload/unconfirmed logout can leave an orphan session until expiry |
| Credential guessing / resource exhaustion | Argon2id, bounded credential/token inputs, generic expected errors | No rate limiter or request-body size limit; timing may differ for unknown accounts |
| Account lifecycle | Active-user check and fresh role lookup | Reactivation can restore an unexpired, unrevoked session; demo roles checked at startup |
| Audit metadata disclosure / integrity | Canonical actor and known target/tool, no deliberate auth secret logging | `/api/events` remains public/global; in-memory history is not durable or tamper-proof; coordinate Malak and AG-36/37 |
| Local storage exposure | Owner-only mode on newly created POSIX database files | Existing permissions unchanged; Windows ACL inspection satisfactory on this checkout, not a portable or effective-access guarantee |
| Supply chain / reproducibility | Existing dependency pins for Argon2/PyJWT, backend CI | Other versions not fully pinned; no committed frontend lockfile or frontend CI; SCA and secret scanner proposed separately |

No critical authentication bypass was identified in the static review of the reviewed implementation; this is not a penetration-test or vulnerability-free guarantee. Public monitoring is a known exposure, not a security claim. Do not change `/api/events` without coordination with its owner.

## 8. Handoff and closure gate

- AG-26: consume `context.role` and `context.actor_id` from the trusted backend path; preserve current identity semantics and extend role/resource rules, not client-controlled roles.
- AG-27: route every tool path (including simulation) through the agreed final `authorize_and_execute()` boundary. Current `execute_tool` / `authorize` is not that completed gateway. Coordinate shared interfaces with agent/API owners.
- AG-30/31 and monitoring work: strict arguments, verified approval and audit scope remain separate. Do not claim scientific controls C1–C6 as fully implemented by AG-25.
- Deterministic security tests support enforcement under controlled calls (level A). Mocked agent calls are not actual Qwen trials (level B), and pass counts do not measure block rate, false positives or latency. Preserve the approved evaluation baseline and do not tune against the final dataset.
- Prepare one PR from the shared branch to `main`, with both Jira keys in the AG-67 commit and AG-25 in the PR title. Verify final CI and current protection rules; the prior audit observed one required approval and `backend-tests`, with review-thread resolution and stale approval dismissal. An independent teammate reviews and merges according to the agreed workflow. No direct push to `main`.
- AG-67 closure requires its evidence/documentation and PR preparation criteria; AG-25 remains open until the parent acceptance criteria and reviewed integration are satisfied. Record actual PR, CI and merge references in the authorized Jira update / PR record after they exist. Do not invent a final SHA or imply that this draft is already merged.

For future validation evidence, record the exact tested implementation SHA and any working-tree changes. A documentation-only evidence update changes the commit SHA; distinguish the tested runtime revision from the eventual documentation commit and verify CI on the final pushed revision. The final PR/merge evidence can live in the PR and Jira rather than requiring a circular self-referential commit.
