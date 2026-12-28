import React from 'react';
import ThemeButton from './ThemeButton.jsx';

function Item({ active, onClick, children }) {
  return <button type="button" className="item" aria-current={active ? 'page' : undefined} onClick={onClick}>{children}</button>;
}

/** Side panel (AG-82): conversations and tools for a user, supervision for the admin, then profile, theme and logout. */
export default function Sidebar({ controller, state, view, onView, open, theme, onTheme }) {
  const { user, conversations, conversationId, approvals } = state;
  const admin = user.role === 'admin';
  return (
    <aside className={open ? 'sidebar open' : 'sidebar'} aria-label="Side panel">
      <div className="brand">AgentGuard</div>
      {admin ? (
        <nav className="menu" aria-label="Supervision">
          <Item active={view === 'activity'} onClick={() => onView('activity')}>Activity</Item>
          <Item active={view === 'security'} onClick={() => onView('security')}>Security test</Item>
        </nav>
      ) : <>
        <button type="button" className="new-chat" onClick={() => { controller.newConversation(); onView('chat'); }}>+ New chat</button>
        <nav className="menu" aria-label="Tools">
          <Item active={view === 'approvals'} onClick={() => onView('approvals')}>Approvals
            {approvals.length > 0 && <span className="count" aria-label={`${approvals.length} waiting`}>{approvals.length}</span>}</Item>
          <Item active={view === 'documents'} onClick={() => onView('documents')}>Documents</Item>
        </nav>
        <h2 className="menu-title">Conversations</h2>
        <nav className="conversations" aria-label="Conversations">
          {conversations.length === 0 && <small>Your conversations appear here until you log out.</small>}
          {conversations.map(c => (
            <div className="conversation" key={c.id}>
              <Item active={view === 'chat' && c.id === conversationId} onClick={() => { controller.openConversation(c.id); onView('chat'); }}>{c.title}</Item>
              <button type="button" className="remove" aria-label={`Delete the conversation "${c.title}"`} title="Delete" onClick={() => controller.deleteConversation(c.id)}>×</button>
            </div>))}
        </nav>
      </>}
      <div className="account">
        <button type="button" className="item profile" aria-current={view === 'profile' ? 'page' : undefined} onClick={() => onView('profile')}>
          <span className="avatar" aria-hidden="true">{user.username.slice(0, 1).toUpperCase()}</span>
          <span><strong>{user.username}</strong><small>{user.role}</small></span>
        </button>
        <ThemeButton theme={theme} onToggle={onTheme} />
        <button type="button" className="quiet" onClick={() => void controller.logout()}>Log out</button>
      </div>
    </aside>
  );
}
