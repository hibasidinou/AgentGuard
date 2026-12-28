import React from 'react';
import Icon from './Icon.jsx';
import AccountMenu from './UserMenu.jsx';
import { LevelBadge } from './EventsTable.jsx';
import { countActivity, decisionsByUser } from '../counters.js';

function Item({ active, onClick, icon, count, countLabel, children }) {
  return <button type="button" className="item" aria-current={active ? 'page' : undefined} onClick={onClick}>
    {icon && <Icon name={icon} />}<span className="item-text">{children}</span>
    {count > 0 && <span className="count" aria-label={`${count} ${countLabel}`}>{count}</span>}</button>;
}

function UserMenu({ controller, state, view, onView }) {
  const { conversations, conversationId, approvals, documents } = state;
  const files = documents.filter(d => d.mine).slice(0, 4);
  return <>
    <button type="button" className="new-chat" onClick={() => { controller.newConversation(); onView('chat'); }}><Icon name="plus" />New chat</button>
    <nav className="menu" aria-label="Tools">
      <Item icon="check" active={view === 'approvals'} onClick={() => onView('approvals')} count={approvals.length} countLabel="waiting">Approvals</Item>
      <Item icon="file" active={view === 'documents'} onClick={() => onView('documents')}>Documents</Item>
    </nav>
    <div className="side-scroll">
      <h2>Conversations</h2>
      <nav aria-label="Conversations">
        {conversations.length === 0 && <p>Your conversations appear here until you log out.</p>}
        {conversations.map(c => (
          <div className="conversation" key={c.id}>
            <Item active={view === 'chat' && c.id === conversationId} onClick={() => { controller.openConversation(c.id); onView('chat'); }}>{c.title}</Item>
            <button type="button" className="remove" aria-label={`Delete the conversation "${c.title}"`} title="Delete" onClick={() => controller.deleteConversation(c.id)}><Icon name="close" size={14} /></button>
          </div>))}
      </nav>
      <h2>My files</h2>
      {files.length === 0 ? <p>No file yet. Add one in Documents.</p>
        : <ul>{files.map(d => <li key={d.id}><span className="item-text">{d.filename}</span><small>{d.classification}</small></li>)}</ul>}
    </div>
  </>;
}

function AdminMenu({ state, view, onView }) {
  const { events, alerts } = state;
  const users = decisionsByUser(events);
  const latest = [...alerts].sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen))).slice(0, 3);
  return <>
    <nav className="menu" aria-label="Supervision">
      <Item icon="chart" active={view === 'activity'} onClick={() => onView('activity')} count={alerts.length} countLabel="alerts">Activity</Item>
      <Item icon="shield" active={view === 'security'} onClick={() => onView('security')}>Security test</Item>
    </nav>
    <div className="side-scroll">
      <h2>Active users</h2>
      {users.length === 0 ? <p>No activity yet.</p>
        : <ul>{users.map(u => <li key={u.user}><span className="item-text">{u.user}</span><small>{u.total} actions</small></li>)}</ul>}
      <h2>Latest alerts</h2>
      {latest.length === 0 ? <p>No alerts.</p>
        : <ul>{latest.map(a => <li key={`${a.actor}-${a.rule}`}><span className="item-text">{a.actor}: {a.reason}</span><LevelBadge level={a.level} /></li>)}</ul>}
    </div>
  </>;
}

/** Side panel (AG-82): conversations and tools for a user, supervision for the admin, then the user menu. */
export default function Sidebar({ controller, state, view, onView, open, theme, onTheme }) {
  const { user, events, alerts, approvalOutcomes } = state;
  const Menu = user.role === 'admin' ? AdminMenu : UserMenu;
  const counts = countActivity(events, alerts, approvalOutcomes);
  return (
    <aside className={open ? 'sidebar open' : 'sidebar'} aria-label="Side panel">
      <div className="brand"><Icon name="shield" size={26} />AgentGuard</div>
      <Menu controller={controller} state={state} view={view} onView={onView} />
      <div className="protection"><Icon name="shield" /><span><strong>{counts.actions} actions checked</strong><small>{counts.blocked} blocked by the rules</small></span></div>
      <AccountMenu controller={controller} state={state} view={view} onView={onView} theme={theme} onTheme={onTheme} />
    </aside>
  );
}
