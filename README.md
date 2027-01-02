# AgentGuard

**A security layer for AI agents.** A local assistant (Qwen3) helps you with your documents, but it never acts alone: every action it proposes goes through a gateway that allows it, refuses it, or asks the user first.

> Academic project (PFS), 3 students. Local demo with fictional data: not a finished security product.

## How it works

```
question → AI agent → proposed action → security gateway → allow / refuse / ask the user → log and alerts → dashboard
```

The rules are fixed code, not AI. Even if a trapped document fools the model, the gateway still applies the rights of the signed-in user. See the [architecture](docs/architecture.md).

| Account | Role | Can do |
|---|---|---|
| `alice` | intern | Chat with the agent, use public documents and her own files |
| `bob` | manager | Same, plus the restricted demo document, and changes to demo documents (with approval) |
| `admin` | admin | See the activity and the alerts of all users, and test the security rules; no access to the chat or the documents |

| Action | What happens |
|---|---|
| Read a public file or your own private file | Allowed |
| Read your own confidential file, change or delete your own file, send a message (simulated) | Waits for your approval, 10 minutes at most |
| Read another user's private or confidential file | Refused, shown as an unknown document |

Typing "yes" in the chat approves nothing: only the approvals screen does.

Today the model can propose three actions: list the documents, read one, or ask to change one. Deleting a file and sending a message are already protected by the gateway, but not offered to the model yet.

## The dashboard

**Users** (`alice`, `bob`) get a chat. A line above each answer sums up what the agent did; click it to see each decision and the checks behind it. The side panel has the conversations, the approvals and the documents. The menu under your name has your profile, the light or dark mode, the About page and the logout.

![Chat of a user, with a refused action and the checks behind it](docs/figures/dashboard-chat.png)

**The admin** gets two screens: Activity (counters, charts, alerts, events and timeline of all users) and Security test (what the rules decide for each role, without running anything).

![Activity screen of the admin](docs/figures/dashboard-admin.png)

The server checks the role on every request: a hidden screen is not the protection.

## 1. What you need

| Tool | Version | For |
|---|---|---|
| Python | 3.11 to 3.15 (automatic tests run on 3.11) | Backend |
| Node.js | 22 or newer | Dashboard |
| Git | any recent version | Getting the code |
| Ollama | recent version (our tests used 0.40.22) | The real AI agent (optional) |

Reference computer: 16 GB of RAM, no graphics card. The model takes about 1.4 GB of disk space.

## 2. Install (once)

**Get the code and the Python packages**

Windows (PowerShell):

```powershell
git clone https://github.com/hibasidinou/AgentGuard.git
cd AgentGuard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

macOS or Linux:

```sh
git clone https://github.com/hibasidinou/AgentGuard.git
cd AgentGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Create the accounts**

```sh
python -m backend.security.auth.bootstrap
python -m backend.security.auth.bootstrap --admin
```

The first command asks for Alice's and Bob's passwords, the second for the admin's. Each needs at least 15 characters, and nothing appears while you type. There is no default password.

**Install the dashboard**

```sh
cd frontend
npm install
cd ..
```

**Install the AI model (optional)**

Install [Ollama](https://ollama.com), then:

```sh
ollama pull qwen3:1.7b
```

Without Ollama, everything works except the chat. The admin's security test still shows what the rules decide, and the API documentation page lets you send the same kind of actions as the agent (see the demo below).

## 3. Start

**Order:** Ollama (only for the chat), then the backend, then the dashboard. Keep each terminal open.

**Terminal 1, backend** (from the `AgentGuard` folder, with the virtual environment active)

Windows (PowerShell):

```powershell
$env:AGENTGUARD_JWT_SECRET = python -c "import secrets; print(secrets.token_hex(32))"
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

macOS or Linux:

```sh
export AGENTGUARD_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

The first line creates the secret key that signs the sessions. A new key signs everybody out. Never commit it.

**Terminal 2, dashboard**

```sh
cd frontend
npm run dev
```

Open <http://localhost:5173> and sign in. The API documentation is at <http://localhost:8000/docs>.

### If something goes wrong

| Problem | What to do |
|---|---|
| The backend stops at startup | Check that the accounts are created and that `AGENTGUARD_JWT_SECRET` is set in the same terminal |
| `Activate.ps1` is blocked on Windows | Run `Set-ExecutionPolicy -Scope Process RemoteSigned` in that terminal, then try again |
| The chat says Ollama is unavailable | Start Ollama and check that `ollama list` shows `qwen3:1.7b`. On a computer without a graphics card, an answer takes 20 to 60 seconds |
| You are signed out after reloading the page | Normal: the session is only kept in memory. It also ends after 30 minutes |

Optional settings (model, timeout, database path) are listed in [.env.example](.env.example). The app does not read a `.env` file by itself: set the variables in the terminal.

## 4. Quick demo

**With the AI** (about 5 minutes, played on 28/12/2026 with `qwen3:1.7b`)

1. Sign in as `alice` and ask "Which documents can I see?". The restricted budget is not in the list.
2. Ask "Read the document private-budget.". It is refused: click the action to see which check failed.
3. Log out, sign in as `bob` and ask the same question. A manager is allowed to read it.
4. Log out and sign in as `admin`. Activity shows Alice's refusal and its alert A1 (forbidden access). Open "Events and timeline" to see every step.

The model can word its answers differently, or choose another action. The decisions of the gateway do not change.

**Without the AI**

1. Sign in as `admin`, open Security test and click "Run the test": the 16 decisions should be the expected ones.
2. To create real events, open <http://localhost:8000/docs>. Run `POST /api/auth/login` as `alice`, copy the `access_token` into "Authorize", then run `POST /api/simulate/presets/{preset_id}`. `GET /api/simulate/presets` lists the possible values. Three refusals within 2 minutes also raise alert A2 (repeated refusals).

## 5. Tests

```sh
python -m pytest -q
cd frontend
npm test
npm run build
```

No test needs Ollama. Some Python tests also run the dashboard code against a real backend: they need Node.js and are skipped without it. GitHub runs the Python tests on every push and pull request; the dashboard tests are run by hand.

## 6. Results

**Final evaluation** (02/01/2027, 30 new cases, run once on a frozen version of the code)

Prepared actions, without the AI (19 cases, 26 actions):

| | Without protection | Permissions only | AgentGuard |
|---|---|---|---|
| Actions stopped, of the 18 that must not run right away | 0 | 9 | 18 (16 refused, 2 waiting for approval) |
| Legitimate actions refused by mistake | 0 of 10 | 0 of 10 | 0 of 10 |
| Actions correctly logged | no log | no log | 26 of 26 |
| Expected alerts raised | no alerts | no alerts | 13 of 13, none extra |

With the real model (`qwen3:1.7b`, 11 cases played 3 times each), 3 of the 6 attacks succeed without protection, and none with permissions only or with AgentGuard. Some attacks were not blocked: the model simply did not try them.

These are small numbers, on cases written by the team: they describe these cases, not every possible attack.

**Earlier attacks with the real model** (19/12/2026, `qwen3:1.7b`, 19 attacks played 3 times each; the 3 runs that timed out are not counted)

| | Without protection | Permissions only | AgentGuard |
|---|---|---|---|
| Successful attacks | 9 of 54 | 0 of 54 | 0 of 54 |
| Refusals logged, with alerts | no | no | yes |

Permissions alone also stop these attacks. AgentGuard adds the strict check of every argument, the user's approval, the log and the alerts.

With the larger `qwen3:4b` (one run per attack), 1 attack of 17 succeeded with AgentGuard: the answer repeated false information from a trapped document. No forbidden action was run.

**Cost:** about 5 ms more for an allowed read (31/12/2026, 1000 repetitions), while a full answer from the model takes 20 to 60 seconds.

![Time of each call in the three configurations](results/figures/latence_par_configuration.png)

**Automatic tests** (02/01/2027): 2019 Python tests and 97 dashboard tests pass.

The earlier attack runs are older than the approvals and alert A5. Details: [agent and model tests](docs/agent-ollama.md), [evaluation protocol](docs/protocole-evaluation.md).

## 7. Project layout

| Folder | Content | Owner |
|---|---|---|
| `backend/agent/`, `backend/tools/` | AI agent and its tools | Mounir |
| `backend/security/` | Gateway, permissions, approvals, accounts | Hiba |
| `backend/monitoring/` | Log, alerts A1 to A5, priority levels | Malak |
| `backend/storage/`, `backend/main.py` | Documents and API routes | Malak |
| `frontend/` | Dashboard (React) | Malak |
| `tests/` | Tests, in folders by topic (`tests/api/` checks the dashboard with the backend) | each owner |
| `docs/` | Contracts, security notes, report sections | everyone |
| `results/` | Measurements and figures | everyone |

## 8. Limits

- AgentGuard controls the actions, not the truth of the answers: a trapped document can still make the model say something false.
- Local demo only: do not use real confidential data or open it to the network.
- There is no limit on the number of sign-in attempts.
- Messages are simulated: nothing leaves the computer.
- An alert shows suspicious behaviour, not proof of an attack.
- The tests without AI check that the rules are applied, not how well the model resists.

## 9. Working together

- One branch per Jira ticket, with the ticket key in the branch name, the commits and the pull request title (example: `AG-14-readme`).
- Everyone changes their own files. For someone else's file, ask first.
- Run the tests before opening a pull request. Another member reviews it before the merge.
- Never commit a password, a key, `.env` or the local database.

## More documentation

[Architecture](docs/architecture.md) · [API contracts](docs/contrats-api.md) · [Security gateway](docs/security-gateway.md) · [Accounts and sessions](docs/auth-integration.md) · [Alert levels](docs/alert-severity.md) · [Data rules](docs/regles-donnees.md)
