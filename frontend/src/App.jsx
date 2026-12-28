import React, { useEffect, useState, useSyncExternalStore } from 'react';
import { createSessionController } from './session.js';
import { readTheme, saveTheme } from './theme.js';
import { COPYRIGHT, PROJECT, USAGE } from './about.js';
import About from './components/About.jsx';
import Approvals from './components/Approvals.jsx';
import AuditLog from './components/AuditLog.jsx';
import ChatPanel from './components/ChatPanel.jsx';
import DocumentsPanel from './components/DocumentsPanel.jsx';
import Icon from './components/Icon.jsx';
import ProfilePanel from './components/ProfilePanel.jsx';
import SecurityTest from './components/SecurityTest.jsx';
import Sidebar from './components/Sidebar.jsx';
import ThemeButton from './components/ThemeButton.jsx';

function Login({ controller, state, theme, onTheme }) {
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
    <main className="login">
      <h1><Icon name="shield" size={38} />AgentGuard</h1>
      <p>An AI assistant for your documents. Every action it takes is checked first.</p>
      <section className="panel">
        <h2>Sign in</h2>
        <form onSubmit={submit}>
          <label htmlFor="username">Username</label>
          <input id="username" name="username" autoComplete="username" required maxLength={64} disabled={locked} />
          <label htmlFor="password">Password</label>
          <input id="password" name="password" type="password" autoComplete="current-password" required maxLength={1024} disabled={locked} />
          <button type="submit" disabled={locked}>{state.status === 'authenticating' ? 'Signing in…' : state.status === 'signingOut' ? 'Signing out…' : 'Sign in'}</button>
        </form>
        {state.notice && <p role="status">{state.notice}</p>}
      </section>
      <ThemeButton theme={theme} onToggle={onTheme} />
      <footer>{COPYRIGHT}<br />{PROJECT}. {USAGE}</footer>
    </main>
  );
}

/** Side panel and one screen (AG-82). The server decides the role and refuses the rest anyway. */
function Workspace({ controller, state, theme, onTheme }) {
  const admin = state.user.role === 'admin';
  const [view, setView] = useState(admin ? 'activity' : 'chat');
  const [menuOpen, setMenuOpen] = useState(false); // small screens only
  function show(name) { setView(name); setMenuOpen(false); }
  return (
    <div className="app">
      <Sidebar controller={controller} state={state} view={view} onView={show} open={menuOpen} theme={theme} onTheme={onTheme} />
      <div className={menuOpen ? 'backdrop open' : 'backdrop'} onClick={() => setMenuOpen(false)} />
      <main className="content">
        <button type="button" className="quiet menu-button" aria-expanded={menuOpen} onClick={() => setMenuOpen(true)}><Icon name="menu" />Menu</button>
        {admin ? <>
          {view === 'activity' && <div className="page"><AuditLog controller={controller} state={state} /></div>}
          {view === 'security' && <div className="page"><SecurityTest controller={controller} state={state} /></div>}
        </> : <>
          {/* Hidden rather than removed, so a half-written question survives a change of screen. */}
          <div className="fill" hidden={view !== 'chat'}><ChatPanel controller={controller} state={state} onView={show} /></div>
          {view === 'approvals' && <div className="page"><Approvals controller={controller} state={state} /></div>}
          {view === 'documents' && <div className="page"><DocumentsPanel controller={controller} state={state} /></div>}
        </>}
        {view === 'profile' && <div className="page"><ProfilePanel controller={controller} state={state} theme={theme} onTheme={onTheme} /></div>}
        {view === 'about' && <div className="page"><About /></div>}
      </main>
    </div>
  );
}

export default function App() {
  const [controller] = useState(() => createSessionController());
  const state = useSyncExternalStore(controller.subscribe, controller.getSnapshot);
  const [theme, setTheme] = useState(() => readTheme(window.localStorage, window.matchMedia('(prefers-color-scheme: dark)').matches));
  useEffect(() => { document.documentElement.dataset.theme = theme; }, [theme]);
  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    saveTheme(window.localStorage, next);
    setTheme(next);
  }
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

  return state.status === 'authenticated'
    ? <Workspace key={state.sessionVersion} controller={controller} state={state} theme={theme} onTheme={toggleTheme} />
    : <Login controller={controller} state={state} theme={theme} onTheme={toggleTheme} />;
}
