# AgentGuard React dashboard

Run `npm install` and `npm run dev` from this directory. Backend URL is `http://localhost:8000` (local lab only). Use Node.js 22 for the tested frontend workflow.

First provision the fictional Alice/Bob accounts and configure the backend signing secret following `docs/auth-sessions.md` in the repository root. Start FastAPI before signing in. Do not put passwords or signing secrets in frontend files.

- Sign in using a provisioned account. `/api/auth/me` supplies the displayed username and role; the server alone authorizes actions.
- The JWT is held in memory, sent as `Authorization: Bearer` to the API, and discarded on logout, expiration or page reload/navigation. There is no browser-persistent token or refresh token. Browser password-manager behavior is separate from JWT storage.
- Users get a chat with a side panel (conversations, approvals, documents, user menu). The admin gets Activity and Security test only (AG-82).
- Conversations stay in memory and are erased on logout or reload. The model sees one question at a time. Only the light or dark choice is saved in the browser.
- The agent and the security test use authenticated requests without identity fields.
- Logout clears local data immediately and calls the server to revoke the session. If revocation cannot be confirmed, the interface says so. Reloading or navigating away does not revoke the server session; an unrevoked session can remain valid until expiration.
- Monitoring (`/api/events`) requires a valid session (AG-34): every user, manager included, only sees their own events and alerts. Only the `admin` account sees the events of every user (AG-78).
- Use only loopback HTTP for this prototype; require HTTPS and review the frontend API origin for any nonlocal deployment. Memory storage does not defeat active XSS. Browser cancellation does not guarantee cancellation of server work already started.

## Verification

```sh
npm test        # Node built-in tests for the session controller; no npm dependencies needed
npm run build   # Vite compilation; requires installed dependencies
```

Controller tests use mocked HTTP responses and a fake clock. They do not exercise React rendering or prove real-browser behavior. For a browser smoke test, sign in as Alice, ask to read `private-budget` (deny), sign out, sign in as Bob (allow), and confirm the old conversations are gone. As admin, run the security test. Test invalid credentials, refresh/reload, and logout while chat is running. The backend test suite independently verifies actual JWT/SQLite enforcement.
