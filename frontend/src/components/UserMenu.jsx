import React, { useEffect, useRef, useState } from 'react';
import Icon, { Avatar } from './Icon.jsx';
import ThemeButton from './ThemeButton.jsx';
import { minutesLeft } from '../profile.js';

/** Click on the user name (AG-82): profile, light or dark mode, about, logout. */
export default function UserMenu({ controller, state, view, onView, theme, onTheme }) {
  const { user, sessionEndsAt } = state;
  const [open, setOpen] = useState(false);
  const box = useRef(null);
  const button = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const outside = event => { if (!box.current?.contains(event.target)) setOpen(false); };
    const escape = event => { if (event.key === 'Escape') { setOpen(false); button.current?.focus(); } };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('keydown', escape);
    return () => { document.removeEventListener('pointerdown', outside); document.removeEventListener('keydown', escape); };
  }, [open]);
  function go(name) { setOpen(false); onView(name); }
  return (
    <div className="account" ref={box}>
      {open && (
        <div className="user-menu" id="user-menu">
          <p>Signed in, {minutesLeft(sessionEndsAt)} min left</p>
          <button type="button" className="quiet" aria-current={view === 'profile' ? 'page' : undefined} onClick={() => go('profile')}><Icon name="user" />My profile</button>
          <ThemeButton theme={theme} onToggle={onTheme} />
          <button type="button" className="quiet" aria-current={view === 'about' ? 'page' : undefined} onClick={() => go('about')}><Icon name="info" />About AgentGuard</button>
          <hr />
          <button type="button" className="quiet" onClick={() => void controller.logout()}><Icon name="logout" />Log out</button>
        </div>)}
      <button type="button" ref={button} className="item" aria-expanded={open} aria-controls="user-menu" onClick={() => setOpen(!open)}>
        <Avatar name={user.username} />
        <span className="who"><strong>{user.username}</strong><small>{user.role}</small></span>
        <Icon name="chevron" size={16} />
      </button>
    </div>
  );
}
