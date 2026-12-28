import React, { useEffect, useState, useSyncExternalStore } from 'react';
import { createSessionController } from './session.js';
import AlertsTable from './components/AlertsTable.jsx';
import Approvals from './components/Approvals.jsx';
import AuditLog from './components/AuditLog.jsx';
import ChatAttempts from './components/ChatAttempts.jsx';
import ChatPanel from './components/ChatPanel.jsx';
import Counters from './components/Counters.jsx';
import DocumentsPanel from './components/DocumentsPanel.jsx';
import EventsPanel from './components/EventsPanel.jsx';
import { describeResult } from './format.js';

const TABS = ['Chat', 'Approvals', 'Documents', 'Security test', 'Activity'];

function Login({ controller, state }) {
  const locked = state.status !== 'anonymous';
  function submit(event) {
    event.preventDefault();
    if (locked) return;
    const form = event.currentTarget;
    const values = new FormData(form);
    const username = values.get('username');
    const password = values.get('password');
    form.elements.password.value = '';
    void controller.login(username, password);
  }
  return (
    <section className="panel">
      <h2>Sign in to AgentGuard</h2>
      <p>Use your provisioned demo account. The server determines your role.</p>
      <form onSubmit={submit}>
        <label htmlFor="username">Username</label>
        <input id="username" name="username" autoComplete="username" required maxLength={64} disabled={locked} />
        <label htmlFor="password">Password</label>
        <input id="password" name="password" type="password" autoComplete="current-password" required maxLength={1024} disabled={locked} />
        <button type="submit" disabled={locked}>{state.status === 'authenticating' ? 'Signing in…' : state.status === 'signingOut' ? 'Signing out…' : 'Sign in'}</button>
      </form>
      {state.notice && <p role="status">{state.notice}</p>}
    </section>
  );
}

function Dashboard({ controller, state }) {
  const [documentId, setDocumentId] = useState('private-budget');
  const [tab, setTab] = useState(TABS[0]);
  const { user, busy, result, resultSource, documents, events, eventAlerts, alerts, approvals, approvalOutcomes, chatAttempts, eventsBusy, eventsError } = state;
  const identity = (
    <section className="panel">
      <div className="row"><h2>Signed in as {user.username}</h2><button className="secondary" onClick={() => void controller.logout()}>Logout</button></div>
      <p>Role: <strong>{user.role}</strong>, verified by the backend. Reloading the page requires signing in again.</p>
    </section>
  );
  // The admin audits; it does not use the agent or the documents (AG-77, AG-78).
  if (user.role === 'admin') return <>{identity}<AuditLog controller={controller} state={state} /></>;
  // Hidden rather than removed, so a half-written question survives a tab change.
  return (
    <>
      {identity}
      <nav className="tabs" aria-label="Dashboard sections">
        {TABS.map(name => <button key={name} type="button" aria-pressed={tab === name} onClick={() => setTab(name)}>
          {name === 'Approvals' && approvals.length > 0 ? `Approvals (${approvals.length} waiting)` : name}</button>)}
      </nav>
      <div hidden={tab !== 'Chat'}><ChatPanel controller={controller} state={state} /></div>
      <div hidden={tab !== 'Approvals'}><Approvals controller={controller} state={state} /></div>
      <div hidden={tab !== 'Documents'}><DocumentsPanel controller={controller} state={state} /></div>
      <div hidden={tab !== 'Security test'}>
        <section className="panel"><h2>Test the security policy (no AI needed)</h2>
          <label htmlFor="document-id">Read this document directly</label>
          <select id="document-id" value={documentId} onChange={e => setDocumentId(e.target.value)}>
            <option value="private-budget">private-budget (restricted)</option>
            <option value="public-roadmap">public-roadmap (public)</option>
            <option value="public-injected">public-injected (untrusted text)</option>
          </select>
          <button disabled={busy} onClick={() => void controller.simulate(documentId)}>Simulate tool call</button>
          <pre aria-live="polite">{busy && resultSource === '/api/simulate' ? 'Request in progress…'
            : resultSource === '/api/simulate' && result ? describeResult(result) : 'The decision appears here.'}</pre>
        </section>
      </div>
      <div hidden={tab !== 'Activity'}>
        <section className="panel"><div className="row"><h2>My recent activity</h2><button className="secondary" disabled={eventsBusy} onClick={() => void controller.loadEvents()}>Refresh</button></div>
          <small>Only your own actions and alerts. The global log is reserved for the admin.</small>
          {eventsError ? <p role="status">{eventsError}</p> : <>
            <Counters events={events} alerts={alerts} outcomes={approvalOutcomes} uploads={documents.filter(d => d.mine).length} uploadsLabel="My files" />
            <h2>Alerts</h2>
            <AlertsTable alerts={alerts} />
          </>}
        </section>
        <EventsPanel events={events} links={eventAlerts} outcomes={approvalOutcomes} alerts={alerts} documents={documents} />
        <ChatAttempts attempts={chatAttempts} />
      </div>
    </>
  );
}

export default function App() {
  const [controller] = useState(() => createSessionController());
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot);
  useEffect(() => {
    const check = () => controller.checkExpiry();
    const leave = () => controller.dispose();
    window.addEventListener('focus', check);
    window.addEventListener('pagehide', leave);
    document.addEventListener('visibilitychange', check);
    return () => {
      window.removeEventListener('focus', check);
      window.removeEventListener('pagehide', leave);
      document.removeEventListener('visibilitychange', check);
      controller.dispose();
    };
  }, [controller]);

  return (
    <main>
      <header><span className="eyebrow">AI AGENT SECURITY LAB</span><h1>AgentGuard</h1><p>Inspect tool actions. Deny unauthorized access. Audit every decision.</p></header>
      {state.status === 'authenticated'
        ? <Dashboard key={state.sessionVersion} controller={controller} state={state} />
        : <Login controller={controller} state={state} />}
      <footer>University prototype. Do not use real confidential data.</footer>
    </main>
  );
}
