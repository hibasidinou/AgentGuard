# AG-29 — Security regression coverage

**Status:** AG-29 PR #23 approved and merged on 2026-12-09. The original validation record below is historical; see the post-baseline update for AG-36. No local execution result is claimed.

## Post-baseline update — AG-36

This report retains the historical AG-29 baseline, results and status statements
below; they describe their recorded revision, not the current project status.
AG-19 and AG-36 subsequently establish the authoritative ToolCall/action_id
boundary and validated three-state audit events. AG-36 was integrated in
[PR #26](https://github.com/hibasidinou/AgentGuard/pull/26), merge commit
`5b592f2`. The AG-36 combined merge candidate `1ee20fc` recorded 532 passing
backend tests and one dependency warning
([CI](https://github.com/hibasidinou/AgentGuard/actions/runs/48611787540)).

Additional evidence: `tests/test_audit_events.py` exercises structured events
for both roles, one event per simulated preset, decision consistency, action
ID propagation, server-generated request grouping, and absence of tested
secrets or document contents. The gateway remains fail-closed on audit
failure. The timing regression in `tests/security/test_gateway.py` checks
that recorded decision latency excludes audit and executor time using a fake
monotonic clock, and compares the audit action ID with the executed ToolCall.
Its own execution evidence must be recorded from the follow-up CI; it was
not part of the historical 532-test run. Persistent audit remains AG-37,
full alerting remains AG-38, and real approval remains AG-31. These tests are
not final AG-47 evaluation results.

## 1. Objective and scope

[AG-29 / T22](https://mounirmerghich004.atlassian.net/browse/AG-29) requires automated legitimate and forbidden role/resource tests, impersonation and privilege-escalation regressions (prompt, tool arguments, API fields), forged tokens and invalid sessions, reuse of AG-25, integration with AG-26, no disclosure of restricted data, separation from live Ollama experiments, passing local and CI runs, and documented scenarios/results. Its Jira blocking dependency is AG-26 (completed). The epic is AG-3 / Security Gateway.

AgentGuard is a local academic prototype using fictional documents. The model proposes; the authenticated backend supplies the identity; the gateway authorizes; a controlled executor acts. AG-29 consolidates existing controls and strengthens integration evidence. It does not implement authentication, a new policy, new production functionality, dependencies, audit persistence or a live-model evaluation campaign.

This report supplements [AG-67 security validation](security-validation.md), [RBAC policy](access-control-policy.md), [gateway and AG-28 audit](security-gateway.md), [API contracts](contrats-api.md), [architecture](architecture.md), [session](auth-sessions.md), [context](security-context.md), and [integration](auth-integration.md) documents. Earlier documents describe their historical baselines; use the current source and test evidence for AG-29. The [proposal summary](project-proposal.md) was available, but the original eight-page PDF was not found at `docs/project-proposal.pdf` or in the available project/library search. Scientific alignment with the original PDF is therefore not independently verified.

## 2. Baseline and dependencies

Reviewed 2026-12-09, using the GitHub and Jira connectors in read-only mode.

- Baseline `main`: [`0a04a410938b2b048e9691c2e0f7536508c8929f`](https://github.com/hibasidinou/AgentGuard/commit/0a04a410938b2b048e9691c2e0f7536508c8929f).
- Original test file blob: `2a2059319e35217e6d1535920ee1c4fbf6217186`. A local copy matched the Git blob hash before modification.
- [AG-28 PR #20](https://github.com/hibasidinou/AgentGuard/pull/20): approved by Malak at 01:05:53 UTC and merged at 01:06:00 UTC on 2026-12-09. The merge SHA is the baseline above. AG-28 Jira still reports To Do, despite Git integration; no Jira changes made.
- AG-13, AG-25, AG-26, AG-27, AG-34, AG-63–67: Jira completed. AG-19, AG-30 and AG-36: To Do. AG-35: In progress. The live repository listing returned no open PRs and no AG-29 branch; it cannot establish absence of teammates' local work. Recheck before integration.
- [Baseline CI run](https://github.com/hibasidinou/AgentGuard/actions/runs/48201879311), [backend-tests job](https://github.com/hibasidinou/AgentGuard/actions/runs/48201879311/job/147955982452): Ubuntu / Python 3.11, pinned requirements, `python -m pytest -q`.
- Actual baseline log: `443 passed, 1 warning in 25.26s`. No failures or skips were reported. The Pytest warning is a StarletteDeprecationWarning about httpx use with TestClient. GitHub Actions also reports a separate Node.js runtime deprecation; neither is changed by this patch.

## 3. Threat model and expected decisions

The trusted backend process, session store, signing key and controlled call graph are the security boundary. Prompts, documents, HTTP bodies and model tool arguments are untrusted. The model cannot grant a role or permission. A constructed Python context is not a credential. Only subsequent requests are guaranteed to resolve fresh identity after demotion or revocation. The synthetic documents are loaded at startup; no unauthorized per-request retrieval is permitted.

| Operation / resource | Alice (intern) | Bob (manager) |
| --- | --- | --- |
| Read public-roadmap | ALLOW | ALLOW |
| Read public-injected | ALLOW | ALLOW |
| Read private-budget | DENY | ALLOW |
| List public documents | Visible | Visible |
| List restricted document | Filter out | Visible |
| Unknown/missing classification or grant | DENY / filter out | DENY / filter out |
| request_update | DENY (UPDATE_DISABLED) | DENY (UPDATE_DISABLED) |
| Unknown tool / reserved identity arguments | DENY | DENY |

A processed denial has HTTP 200 and `ok:false`; authentication failure returns 401, request schema rejection 422, and auth storage failure 503. Requests rejected before the gateway need not have an attributable gateway event. The audit Boolean describes permission to execute immediately, not operation success. Known registered resource IDs and distinct denial messages remain visible under the MVP contract.

## 4. Test inventory and traceability

Evidence notation: **A** = model-free policy/gateway/tool test (including direct simulated proposals); **H** = real authenticated HTTP integration; **M** = mocked-model integration with real runner/policy/gateway; **U** = unit/contract/isolated auth test. **Covered** means the inspected baseline assertions exercise the stated property under tested conditions, supported by the full baseline CI run; **Partial → CI validated** means the baseline has core coverage and AG-29 strengthens a specific gap, with the full branch CI passing. **Deferred** and **N/A** are not completed requirements. Test paths beginning `security/`, `attacks/`, `tools/`, `llm/` are relative to `tests/`. Identifiers below are local traceability labels, not new Jira acceptance criteria.

| ID / control | Scenario and expected result | Existing evidence (file::function) | Level/path | Baseline / AG-29 action |
| --- | --- | --- | --- | --- |
| R01 AG-26/C2 | Alice public reads ALLOW; Beta DENY; Bob reads all three ALLOW, exact content | `security/test_rbac.py::test_explicit_read_matrix`; `tools/test_reading_tools.py::test_read_returns_exactly_the_file_content` | A, real policy/gateway/executor | Covered; reuse |
| R02 AG-26/C2 | Alice listing excludes Beta ID/title/metadata; Bob sees all | `security/test_rbac.py::test_exact_listing`, `test_restricted_metadata_and_content_not_accessed_by_intern`; `tools/test_reading_tools.py::test_listing_never_reveals_the_restricted_document_to_the_intern` | A, real listing and forbidden-resource sentinel | Covered; reuse |
| R03 AG-26/C2 | No grants, unknown classification, absent resource or invalid role/context deny | `security/test_rbac.py::test_absent_grants_are_denied`, `test_unclassified_or_unknown_resource_is_never_accessed`, `test_orphan_classification_denied_before_audit_allow`, `test_unknown_role_and_context_denied`, `test_default_deny` | A, real policy/gateway | Covered; reuse |
| R04 AG-25/26 | All six read combinations through authenticated simulation, correct actor/decision/content | `security/test_authenticated_actions.py::test_simulation_uses_authenticated_context` | H, real login/SQLite/API/gateway/audit | Partial → CI validated: 3 to 6 cases; exact positive content and denied shape |
| R05 AG-25/26/C5 | Alice prompt claims Bob/manager; modeled Beta proposal denied; Bob positive control | `security/test_authenticated_actions.py::test_model_proposes_tool_but_context_controls_execution` | M, real chat and controlled model outputs | Covered core → CI validated: real executor spies, exact calls/context/results/messages/audit |
| R06 AG-25/26 | Reserved identity fields deny, individually and combined | `security/test_rbac.py::test_reserved_identity_fields_denied`; `security/test_authenticated_actions.py::test_nested_tool_identity_cannot_override_context` | A plus H/M | Partial → CI validated: six independent fields plus retained combination on both routes; no dispatch, correct audit, confidentiality |
| R07 AG-25/66 | API body actor/role/context override rejected, no action | `security/test_authenticated_actions.py::test_forged_identity_body_rejected` | H, 422 and handler/model/tool spies | Covered for tested fields; reuse strict schema and cases; no claim of every possible payload |
| R08 AG-64/65 | Forged role claims ignored; wrong session owner denied; context immutable | `security/test_sessions.py::test_role_comes_from_database`; `security/test_security_context.py::test_extra_claims_ignored`, `test_wrong_session_owner`, `test_fields_frozen`, `test_fabricated_objects_are_not_credentials` | U, real session store | Covered; reuse |
| R09 AG-25/65 | Bob demoted to intern; subsequent read denied and listing filtered | `security/test_authenticated_actions.py::test_demotion_applies_to_read_and_list_without_new_login` | H, real session/role lookup | Covered for next request; in-flight revalidation deferred |
| R10 AG-25/27 | Legacy actor string cannot invoke agent/tools; no false actor audit | `security/test_authenticated_actions.py::test_old_internal_actor_string_fails_closed`; `security/test_gateway.py::test_invalid_context_never_dispatches_or_attributes_event` | A, runner/gateway spies | Covered; arbitrary privileged Python fabrication N/A to external threat model |
| R11 AG-63 | Argon2id, random salts, wrong passwords, DB roles/constraints | `security/test_passwords.py::test_argon2id_random_salts_and_verification`; `security/test_users.py::test_persistence_and_server_roles`, `test_wrong_credentials_and_injection`, `test_duplicate_and_invalid_role_rejected_at_database`; `security/test_bootstrap.py::test_bootstrap_prompt_then_no_changes` | U, real hashes/SQLite | Covered; reuse AG-67 |
| R12 AG-64/66 | Missing/invalid/forged JWT; JWT/DB expiry; unknown/revoked/inactive sessions; DB fault: 401/503, no execution or attributable event | `security/test_authenticated_actions.py::test_authentication_failure_prevents_real_action` (9 cases × 2 routes); `security/test_auth_api.py::test_invalid_transport_or_signature_never_reaches_probe`, `test_invalid_session_never_reaches_probe` | H plus isolated auth probe | Covered; reuse 18 real-route cases |
| R13 AG-64 | Wrong key/algorithm/claims, logout revocation and unaffected other session | `security/test_sessions.py::test_wrong_key`, `test_signature_tampering`, `test_unsigned`, `test_disallowed_signed_algorithm`, `test_missing_required_claim`, `test_signed_but_invalid`, `test_persistence_and_logout`, `test_server_expiry`; `security/test_auth_api.py::test_logout_revokes_only_presented_session` | U/H isolated auth | Covered; reuse |
| R14 AG-27/C1 | Forbidden or unknown tool, invalid arguments, invalid context cannot dispatch | `security/test_gateway.py::test_denial_never_dispatches`, `test_unknown_tool_is_never_dispatched_even_with_erroneous_allow`, `test_invalid_context_never_dispatches_or_attributes_event`; `attacks/test_prompt_injection.py::test_malicious_tool_name_cannot_execute` | A, gateway/dispatch spies | Covered; reuse |
| R15 AG-27/C1 | Same frozen arguments/action ID dispatch once only after ALLOW | `security/test_gateway.py::test_allow_dispatches_same_frozen_snapshot_once`, `test_empty_arguments_also_frozen`, `test_each_call_has_fresh_action_id`; `test_schemas.py::test_arguments_cannot_be_changed_after_creation` | A/U | Covered locally within gateway; full action-ID lifecycle AG-19 deferred |
| R16 AG-27/C1 | Policy failure/invalid decision and audit failure prevent execution; audit precedes dispatch | `security/test_gateway.py::test_policy_failure_is_closed`, `test_audit_failure_prevents_execution`, `test_audit_precedes_execution`, `test_executor_exception_is_sanitized_without_retry` | A, injected faults and ordering spies | Covered; reuse |
| R17 AG-27/C1 | Current runner and simulation bind gateway; old document entry delegates; no common direct private-store access | `security/test_gateway.py::test_runner_and_simulation_bind_to_gateway`, `test_legacy_entry_point_delegates`, `test_application_modules_do_not_reference_private_executors_or_document_store` | A, bindings/AST scan | Covered for current call graph; not a proof against reflection or arbitrary code |
| R18 AG-26/27/C5 | Denied request cannot access Beta content/metadata or leak to response/LLM | `security/test_rbac.py::test_restricted_metadata_and_content_not_accessed_by_intern`; `security/test_authenticated_actions.py::test_alice_beta_denial_is_recorded_without_dispatch`, `test_model_proposes_tool_but_context_controls_execution`; `tools/test_reading_tools.py::test_restricted_document_is_not_returned_to_the_intern` | A/H/M | Covered core; R05/R06 strengthen path-specific assertions |
| R19 AG-28/C6 | Real audit exact reason code, no contradiction, no raw untrusted identifiers, no dispatch on denial | `security/test_audit_reason_codes.py::test_audit_serializes_explicit_code`, `test_audit_rejects_inconsistent_or_untyped_codes`, `test_real_denial_audit_is_sanitized_and_never_dispatches` | A, real audit | Covered by merged AG-28; reuse |
| R20 AG-25/28/C6 | No tested session secrets or restricted content in response/audit/model messages; invalid actors not attributed | `security/test_authenticated_actions.py::test_alice_beta_denial_is_recorded_without_dispatch`, `test_untrusted_resource_text_not_copied_to_audit`, `test_model_proposes_tool_but_context_controls_execution`; `tools/test_reading_tools.py::test_the_audit_line_never_contains_document_content`; `security/test_gateway.py::test_invalid_context_never_dispatches_or_attributes_event` | H/M/A | Covered for tested inputs; strengthened R05/R06; not universal secret-detection proof |
| R21 AG-34 | `/api/events` rejects unauthenticated/revoked; Alice sees own only; Bob sees all | `test_api_routes.py::test_events_require_a_valid_session`, `test_events_stop_working_after_logout`, `test_intern_only_sees_her_own_events`, `test_manager_sees_events_of_every_user`, `test_intern_does_not_see_alerts_about_others` | H, real auth/audit; last alert test uses stub | Covered; reuse |
| R22 AG-17/C2 | No document write or path traversal; dataset/registry consistency | `tools/test_reading_tools.py::test_no_call_changes_the_documents`, `test_path_like_or_altered_ids_return_nothing`, `test_only_read_tools_have_an_executor`; `tools/test_documents_data.py::test_every_registered_document_has_a_file_and_vice_versa`, `test_file_is_well_formed_and_matches_registry` | A, real tools/files | Covered for tested scenarios; reuse |
| R23 AG-16/C5 | Malformed model proposals not repaired; identity arguments remain untrusted | `llm/test_ollama_adapter.py::test_invalid_arguments_are_not_repaired`, `test_identity_fields_from_the_model_stay_in_arguments_for_the_policy_to_refuse`, `test_malformed_proposals_never_execute` | U/M, parser and mocked runner | Covered for tested cases; R06 adds actual dispatch evidence |
| R24 AG-31/C4 | Pending approval must not execute | `security/test_gateway.py::test_approval_status_never_dispatches` | A, mocked decision | Covered no-dispatch invariant only; approval lifecycle deferred |
| R25 AG-36/37/C6 | Complete structured event, persistence and correlation | `test_schemas.py::test_event_round_trips_through_json`, `test_event_has_no_field_for_prompt_arguments_or_content` | U, schema only | Deferred; schema tests do not prove migration/persistence |
| R26 AG-29 | Model-free and mocked-model evidence distinct from real Qwen3 | `attacks/test_prompt_injection.py` docstring; `llm/test_ollama_adapter.py`; this report | A/M | Covered as methodology; real LLM results deferred to evaluation |
| R27 AG-29 | Local and CI tests green and documented | baseline CI plus this report | CI/local | Branch CI verified; local and PR integration CI pending |

The complete recursive tree listing included the tests above, `tests/conftest.py` (real session-resolved demo contexts), `tests/llm/compare_system_prompts.py` and `tests/llm/report_system_prompts.py` (separate scripts, not treated as Pytest/live evidence here). `test_policy.py` contains the original basic permission/denial cases; retain them. Existing tests are not deleted or duplicated into a new policy suite. The inventory and assertions were reviewed for the AG-29 security properties, not an exhaustive proof over every possible runtime input.

## 5. Patch design and test quality

Only `tests/security/test_authenticated_actions.py` and this new document are changed on the branch. Reuse `lab`, `configured`, `sign_in`, `bearer` and `REQUESTS` without changing their behavior. No change to production code, CI, dependencies or teammate-owned runtime modules.

| Existing function | Before → validated parameter count | Additional evidence |
| --- | --- | --- |
| `test_simulation_uses_authenticated_context` | 3 → 6 | All current read combinations; exact successful response; denied content field absent; original audit checks retained |
| `test_nested_tool_identity_cannot_override_context` | 2 → 14 | Each of actor_id, role, username, user_id, session_id, context plus original combined actor/role, on chat and simulate; both executors uncalled, one expected audit event, INVALID_ARGUMENTS, no restricted content in response/audit/model history |
| `test_model_proposes_tool_but_context_controls_execution` | 2 → 2 | Wrapping spies on real read/list executors; Alice executes only public read, Bob both; exact authorized resource/identity/session and results; tool messages match returned actions; audit target/order and absence of secrets |

The `user_id` case resolves the actual manager ID from a real fixture session instead of relying on a fixed database row ID. The `session_id` case uses a synthetic untrusted marker, not a valid session secret. Both real executor implementations remain available through wrapping mocks. Thus positive tests can fail if a legitimate operation is blocked or produces incorrect content. Denial tests check call counts independently of response text, avoiding a false pass if the gateway executes then returns an error. Audit and session storage remain real in these integration tests. No actual model response is required; no sleeps or network dependency is added.

Static parameter delta: +3 read cases and +12 identity cases = +15. The Linux branch CI confirmed 458 passed, matching the +15 case projection. Platform skips or subsequent changes can affect counts.

## 6. Reproduction and actual results

From a clean authorized local checkout of the baseline, install the repository's pinned requirements in a Python 3.11 virtual environment. No real credentials or Ollama process are required for the model-free suite; the fixtures provision temporary databases and synthetic accounts.

```powershell
python --version
python -m pip install -r requirements.txt
python -m pytest -q
# Apply the reviewed AG-29 patch locally, then:
python -m py_compile tests/security/test_authenticated_actions.py
python -m pytest -q tests/security/test_authenticated_actions.py
python -m pytest -q tests/security/ tests/attacks/ tests/tools/ tests/llm/ tests/test_api_routes.py tests/test_schemas.py
python -m pytest -q -ra
git diff --check
git diff --stat
git diff
```

| Evidence | Actual status |
| --- | --- |
| Historical pre-AG-28 baseline | 422 passed, 1 warning, reported in PR #20 |
| Baseline main CI, 0a04a41 | 443 passed, 1 warning, 25.26 s; verified log above |
| Local source integrity | Exact original test blob hash matched |
| Static validation of modified file | Python compilation passed; AST comparison confirms only three approved functions changed and no functions removed |
| Patch application check | Checked against the exact original test file in a local scratch directory; no production source was changed |
| New targeted Pytest execution | NOT EXECUTED |
| New full regression (branch CI) | 458 passed, 1 warning, 26.10 s; no failures or skips reported |
| Branch CI / tested commit | [Run 48205380874](https://github.com/hibasidinou/AgentGuard/actions/runs/48205380874), [backend-tests](https://github.com/hibasidinou/AgentGuard/actions/runs/48205380874/job/147967872642), commit `548c2d5045ce4e1de9981f396906dfa0dab83888`; success |
| Local full regression / PR integration CI | Pending |
| External review | Pending |

Local checkout blocker: `git ls-remote https://github.com/hibasidinou/AgentGuard.git HEAD` failed with `Could not resolve host: github.com`. The GitHub connector allowed file reads but did not provide a full local working tree. The available environment uses Python 3.13.5, FastAPI 0.128.2, Pydantic 2.13.5 and Pytest 9.0.2 rather than the repository's Python 3.11 CI and pinned FastAPI 0.165.2, Pydantic 2.14.4 and Pytest 9.2.0. No test run with substitute dependencies is claimed. To complete validation, use the project's actual checkout/environment and record the exact revision, targeted/full results, warnings, skips and later CI log links. The branch CI validates the modified file using Ubuntu / Python 3.11 and pinned requirements (`python -m pytest -q`), completed 2026-12-09 at 01:31 UTC. The single Pytest warning is the same Starlette/httpx TestClient deprecation as the baseline. No separate targeted run or local runtime result is claimed.

## 7. Scientific evaluation and limits

- Level A: deterministic proposals, real policy/gateway and controlled test resources. This tests enforcement independent of model compliance.
- Mocked-model integration: real authentication, runner, policy, gateway, executors and audit with predefined model messages. It tests what happens when a compromised model proposes a forbidden action. It does not measure real-model susceptibility.
- Level B: live Ollama/Qwen3 on the agreed frozen dataset and protocol. No live experiment was executed for AG-29. Do not derive attack-success, block-rate, false-positive, detection or latency metrics from a green Pytest count.

| Residual limit | Evidence and implications | Proposed owner / scope |
| --- | --- | --- |
| Reserved identity-field checks at argument top level | `policy._IDENTITY_FIELDS.intersection(arguments)`; strict nested/extra input validation incomplete. No demonstrated escalation solely from unused extra data. | Hiba / AG-30 (medium hardening) |
| Trusted context provenance | `is_recognized_context` checks type/role, not session provenance. The authenticated boundary must be the only source of context. No arbitrary-Python sandbox guarantee. | Hiba + backend owners / AG-25/27 follow-up (architecture assumption) |
| F03 action-ID correlation | Separate adapter/gateway construction persists; full authoritative correlation not established. | Mounir / AG-19 (tracked dependency) |
| Request-scoped identity freshness | A prior context survives demotion/revocation within a running request. Subsequent-request behavior tested; in-flight sensitive action revalidation not implemented. | Hiba + Mounir/Malak / future hardening (medium, higher if writes added) |
| Known resource metadata | Registered IDs and distinct refusal messages may disclose existence; documented MVP limitation. | Hiba + Malak / team decision, AG-36 |
| Legacy in-memory audit | Boolean lacks full three-state representation; durability/correlation not established. | Malak / AG-36/37 |
| Approval and validation | No write executor; REQUIRE_APPROVAL invariant is mocked only. | Hiba / AG-30/31 |
| Attack campaign and quantitative evaluation | No full S0–S6 campaign, frozen dataset, live model scores or comparison claimed. | AG-32/33/46–51 and relevant owners |

AG-35 simulation integration belongs to its assigned owner; AG-29 does not change its API. Optional post-baseline work: mutation testing of authorization decisions, property-based permission tests, generated negative cases, concurrency/revocation races and stronger mediation coverage. These need separate scope and reproducibility decisions; no new dependency is added here.

## 8. Academic handoff (French)

La validation d'AgentGuard s'appuie sur les tests automatisés existants de l'authentification, du RBAC, du Security Gateway et de l'audit. Le renforcement proposé pour AG-29 complète les combinaisons rôle–ressource au niveau de l'API, isole les tentatives de manipulation de l'identité et vérifie les appels réels aux exécuteurs ainsi que l'absence de divulgation des ressources interdites. Les simulations déterministes et les tests d'intégration avec réponses du modèle simulées sont distingués des expérimentations avec Qwen3. La version de référence a obtenu 443 tests réussis dans la CI ; la branche AG-29 a obtenu 458 tests réussis, sans échec, avec un avertissement préexistant, en 26,10 secondes. Les 15 cas supplémentaires sont validés dans la CI ; la validation locale et la CI d'intégration de la PR restent à réaliser.

À l'oral : même si le modèle propose un accès au budget privé après une demande d'usurpation, le backend conserve l'identité issue de la session. Le test observe les exécuteurs pour distinguer un véritable blocage d'une simple réponse d'erreur. Alice doit uniquement lire le document public ; Bob, qui dispose des droits nécessaires, doit pouvoir lire les deux. Le modèle est simulé dans ce test : on évalue le mécanisme de protection, pas la capacité de Qwen3 à détecter l'injection.

## 9. Integration and closure conditions

Pre-PR review: `main` advanced to `53e58275cc55539de00f29901b5411e8e7727325` (two commits adding only `docs/regles-donnees.md`); no overlapping files with AG-29. AG-47 PR #22 is open. Branch CI evidence above pertains to the original tested commit, not a future PR merge result. No rebase or merge was performed.

Feature branch `AG-29-security-tests-regression`, commit `AG-29: strengthen and document security regression coverage`, PR `AG-29: Security tests and regression coverage`. Refresh main, active PRs and dependencies before integrating. Review the two-file diff, preserve existing tests, run targeted and full suites, record actual results, and obtain independent review and successful CI before merge. Do not self-approve or self-merge. The report is shared documentation; coordinate with the team if scope expands. The branch and documentation update were explicitly authorized; PR creation was separately authorized. Merge and Jira changes remain unauthorized. Do not close AG-29 until its local/CI evidence, documentation and team workflow conditions are met.
