import React from 'react';
import Counters from './Counters.jsx';

const ROLE_TEXT = {
  intern: 'You can use the agent on your own files and on public documents.',
  manager: 'You can use the agent on your own files, on public documents and on the restricted demo document.',
  admin: 'You supervise the activity of every user. You have no access to the files or to the chat.',
};

/** Who is signed in, and for a user a summary of their own activity (AG-82). */
export default function ProfilePanel({ state }) {
  const { user, events, alerts, approvalOutcomes, documents, eventsError } = state;
  return (
    <section className="panel">
      <h1>{user.username}</h1>
      <p>Role: <strong>{user.role}</strong>, verified by the server.</p>
      <p>{ROLE_TEXT[user.role]}</p>
      <p>Your session ends after 30 minutes, when you log out or when you reload the page. The conversations are then erased.</p>
      {user.role !== 'admin' && <>
        <h2>My recent activity</h2>
        {eventsError ? <p role="status">{eventsError}</p>
          : <Counters events={events} alerts={alerts} outcomes={approvalOutcomes} uploads={documents.filter(d => d.mine).length} uploadsLabel="My files" />}
      </>}
    </section>
  );
}
