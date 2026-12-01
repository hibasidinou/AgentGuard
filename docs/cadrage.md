# AG-11 — Technical baseline and ownership

> REVIEW DRAFT — security contributor's input for Mounir and the team. This is an inventory and a proposed baseline, not a ratified version freeze. No dependencies, runtime code, CI or repository settings are changed by this contribution.

## Scope and evidence

- [AG-11 / T4](https://mounirmerghich004.atlassian.net/browse/AG-11): stack, versions, ownership and installability. Assigned to Mounir; [AG-8](https://mounirmerghich004.atlassian.net/browse/AG-8) is marked done; AG-13 depends on AG-11.
- Inspected main revision [4f7a7bb](https://github.com/hibasidinou/AgentGuard/commit/4f7a7bb2c9a42daa310fba339552ce29ae1e5c33), 2026-12-01.
- Evidence: [requirements](../requirements.txt), [frontend manifest](../frontend/package.json), [CI](../.github/workflows/ci.yml), [README](../README.md), [architecture](architecture.md), [project proposal summary](project-proposal.md), [auth integration](auth-integration.md), [RBAC](access-control-policy.md).
- The original detailed proposal PDF was not available for direct inspection. The repository summary and Jira define the working scope; review against the original before ratification.

## 1. Stack inventory and reproducibility

The agreed Jira stack is a single local Python/FastAPI backend, SQLite, Qwen3 via Ollama, React/Vite, Pytest and GitHub. No additional platform, cloud service or model training is needed.

| Component | Declared constraint / current configuration | Observed baseline or open point |
|---|---|---|
| Python | 3.11+ in README | CI Python 3.11.18; Windows 3.13.13 reported for AG-26 |
| FastAPI | >=0.115,<1 | 0.165.0 in AG-26 CI |
| Pydantic | Imported directly; resolved transitively via FastAPI, not declared separately | 2.14.4 in AG-26 CI; explicitly declare compatible range or pin after review |
| Uvicorn | uvicorn[standard]>=0.30,<1 | 0.55.0 in AG-26 CI |
| HTTPX | >=0.27,<1 | 0.29.0 in AG-26 CI |
| Pytest | >=8,<10 | 9.2.0 in AG-26 CI |
| argon2-cffi | ==25.1.0 | 25.1.0 in AG-26 CI |
| PyJWT | ==2.13.0 | 2.13.0 in AG-26 CI |
| SQLite | Python standard-library sqlite3 | Record actual SQLite runtime version on reference machine |
| Ollama / Qwen3 | OLLAMA_URL defaults to local /api/chat; OLLAMA_MODEL defaults to qwen3:1.7b | Record actual Ollama version, model tag/digest and hardware before model trials; no model needed for Level A |
| Node / npm | Node 22 recommended by frontend README; no engines field | Record exact Node/npm versions during clean install |
| React / React DOM | ^19.0.0 | Actual resolved versions not confirmed here |
| Vite | ^6.0.0 | Actual resolved version not confirmed here |
| Git / GitHub | One branch per ticket; PR and independent review | Branch protection settings not verified by this audit |

The [AG-26 PR CI job](https://github.com/hibasidinou/AgentGuard/actions/runs/46302646302/job/141470813896) recorded 224 passed, 1 warning in 16.22 s. It is historical evidence for the tested revision/environment, not a clean-install result for this draft. The workflow runs backend tests only on ubuntu-latest for push and pull_request. The warning concerns Starlette/TestClient and HTTPX; do not change shared dependencies merely to suppress it.

**Gap:** direct version ranges and caret ranges are not a reproducible lock; Pydantic is a direct import but transitive dependency. No tracked frontend/package-lock.json was found at the inspected revision. The team should approve a reference Python/Node version and resolve direct and transitive versions in clean environments before freezing. Do not copy a global pip freeze from an unrelated environment; do not commit a platform-specific lock without checking supported platforms. A frontend lockfile should be generated and reviewed by its owner; npm ci is appropriate after it is committed. For Python, choose an agreed lock/constraints method with Windows/Linux verification, keeping requirements.txt installable. Exact versions above are evidence, not an instruction to downgrade or upgrade.

## 2. Ownership and module boundaries

| Path | Owner according to AG-11 | Responsibility |
|---|---|---|
| backend/agent/ | Mounir | Model adapter and bounded orchestration; proposes calls, never grants authority |
| backend/tools/ | Mounir | Controlled resource operations; no arbitrary filesystem, network or shell tool |
| backend/security/ | Hiba | Auth, trusted context, RBAC, mandatory gateway and later validation/approval |
| tests/security/, tests/attacks/ | Hiba | Deterministic enforcement and attack regression tests |
| backend/main.py, backend/monitoring/, frontend/ | Malak | API boundary, audit/alerts, presentation |
| docs/ | All | Shared architecture, contracts, evidence and handover |
| requirements.txt, CI, shared schemas, storage contracts | Coordinate all affected owners | Changes require review; no unilateral changes |

Existing authentication is server-owned: signed revocable JWT, SQLite session/user validation, immutable SecurityContext. Alice (intern) and Bob (manager) are synthetic accounts; client/model text cannot choose identity or role. Current authorized tool path is shared execute_tool -> authorize -> audit -> controlled operation. The planned AG-27 gateway is not yet implemented. AG-13 defines shared contracts before integration; AG-30 handles strict arguments; AG-31 handles verified human approval. Do not conflate planned and implemented controls.

```text
Current: React -> FastAPI -> authenticated context -> agent OR simulation
                                      -> execute_tool -> RBAC -> audit -> operation (only if allowed)
Target:  React -> FastAPI -> authenticated context -> agent OR simulation
                                      -> security gateway (C1) -> RBAC (C2)
                                      -> controlled executor (ALLOW only)
                                      -> correlated audit
```

The target diagram is logical, not a claim of new functionality. C3/C4 and persistent/role-scoped monitoring are subsequent work.

## 3. Clean environment verification protocol

Run from a clean checkout of the reference revision (not over existing local work). Windows PowerShell example:

```powershell
git status --short --branch
git rev-parse HEAD
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q -ra
.\.venv\Scripts\python.exe -c "import sys, sqlite3; print(sys.version); print(sqlite3.sqlite_version)"
.\.venv\Scripts\python.exe -m pip freeze
node --version
npm --version
Set-Location frontend
npm install
npm test
npm run build
npm ls --depth=0
```

On Linux, use python3.11 -m venv .venv and .venv/bin/python instead. Save the version/install/test output as review evidence, without secrets or database contents. If .venv already exists, use a separate clean environment rather than deleting it. npm install may create or update a local lockfile: inspect and coordinate before tracking it. For the runtime smoke test follow the root README (interactive fictional user provisioning, local signing secret, loopback backend/frontend); no secrets in logs, screenshots, commits or frontend. Ollama is optional for backend tests. Record actual model digest and hardware for Level B only. Existing local files and stashes must be preserved.

## 4. Security and scope constraints

- Local academic prototype, fictional data only, loopback endpoints. No unrestricted tools or real confidential resources.
- Do not grant authority to untrusted prompts, model messages or documents; fail closed at authorization boundaries. Preserve AG-25/26 protections.
- Current public /api/events feed, in-memory audit, active XSS and session snapshot limitations are documented risks; not solved by stack ratification.
- One branch per main Jira ticket, key in commit/PR, independent review and merge by another member. No direct main push. No unapproved contract/owner changes.

## 5. Ratification checklist (not yet completed)

- [x] Inventory current manifest constraints and historical backend CI versions.
- [x] Document owners and existing vs target boundaries.
- [ ] Mounir verifies his local work and agrees to this contribution; all owners validate stack and boundaries.
- [ ] Agree on exact supported runtimes, direct dependencies, lock/constraints strategy and model identification.
- [ ] Malak verifies frontend clean installation/build and coordinates lockfile; Mounir verifies local Ollama version/model.
- [ ] Verify clean backend installation, pip check and tests on reference Linux/Windows environments; capture evidence.
- [ ] Compare with detailed proposal PDF; update this draft and associated manifests only with owner approval.
- [ ] Independent PR review, merge, and Jira closure by authorized team members.

AG-13 remains dependent on validated AG-11. This document is a review contribution, not a substitute for the above acceptance evidence.
