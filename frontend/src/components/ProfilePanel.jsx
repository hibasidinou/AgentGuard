import React from 'react';
import Counters from './Counters.jsx';
import Icon, { Avatar } from './Icon.jsx';
import { ACCESS, ACCESS_LABEL, minutesLeft } from '../profile.js';

const ACCESS_ICON = { yes: 'tick', approval: 'clock', no: 'close' };
const ACCESS_CLASS = { yes: 'passed', approval: 'waiting', no: 'refused' };
const time = ms => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

/** Who is signed in, what the role allows, the session, the display and the data kept (AG-82). */
export default function ProfilePanel({ controller, state, theme, onTheme }) {
  const { user, events, alerts, approvalOutcomes, documents, eventsError, conversations, sessionStartedAt, sessionEndsAt } = state;
  const admin = user.role === 'admin';
  return (
    <>
      <section className="panel profile-head">
        <Avatar name={user.username} size={64} />
        <div><h1>{user.username}</h1><span className="badge">{user.role}</span> <small>Role given by the server</small></div>
      </section>
      <section className="panel"><h2>What I can do</h2>
        <ul className="steps">{ACCESS[user.role].map(([kind, text]) => (
          <li key={kind} className={ACCESS_CLASS[kind]}><Icon name={ACCESS_ICON[kind]} size={16} /><span><strong>{ACCESS_LABEL[kind]}</strong><br />{text}</span></li>))}
        </ul>
      </section>
      <div className="cols">
        <section className="panel"><h2>Session</h2>
          <dl><dt>Signed in at</dt><dd>{time(sessionStartedAt)}</dd><dt>Ends at</dt><dd>{time(sessionEndsAt)} ({minutesLeft(sessionEndsAt)} min left)</dd></dl>
          <button type="button" className="secondary" onClick={() => void controller.logout()}>Log out</button>
        </section>
        <section className="panel"><h2>Display</h2>
          <p>This choice is kept in this browser.</p>
          <div className="switch" role="group" aria-label="Display mode">{['light', 'dark'].map(mode => (
            <button key={mode} type="button" aria-pressed={theme === mode} onClick={() => { if (theme !== mode) onTheme(); }}><Icon name={mode === 'light' ? 'sun' : 'moon'} size={16} />{mode === 'light' ? 'Light' : 'Dark'}</button>))}
          </div>
        </section>
      </div>
      {!admin && <>
        <section className="panel"><h2>My recent activity</h2>
          {eventsError ? <p role="status">{eventsError}</p>
            : <Counters events={events} alerts={alerts} outcomes={approvalOutcomes} uploads={documents.filter(d => d.mine).length} uploadsLabel="My files" />}
        </section>
        <section className="panel"><h2>My data</h2>
          <p>Conversations stay in this page only and are erased when you log out or reload. Your files stay on the server. Each action of the agent is written in the security log, without the text of your questions.</p>
          <button type="button" className="secondary" disabled={conversations.length === 0} onClick={() => controller.clearConversations()}>Erase my conversations ({conversations.length})</button>
        </section>
      </>}
    </>
  );
}
