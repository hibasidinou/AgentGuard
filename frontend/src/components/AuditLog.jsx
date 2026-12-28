import React from 'react';
import AlertsTable from './AlertsTable.jsx';
import ChatAttempts from './ChatAttempts.jsx';
import Counters from './Counters.jsx';
import EventsPanel from './EventsPanel.jsx';
import { formatTime } from '../incidents.js';

/**
 * Audit screen of the admin (AG-78): global log, every alert, refused uploads.
 * Shown only when the server says the role is admin; the server also refuses
 * the global view to every other role, so hiding it here is not the protection.
 * Only metadata is shown: never a file content, a file name or a token.
 */
export default function AuditLog({ controller, state }) {
  const { events, eventAlerts, alerts, approvalOutcomes, chatAttempts, uploadRejections, eventsBusy, eventsError } = state;
  return (
    <>
      <section className="panel">
        <div className="row"><h2>Audit log (all users)</h2><button className="secondary" disabled={eventsBusy} onClick={() => void controller.loadEvents()}>Refresh</button></div>
        <small>Admin only. Real decisions and reasons, newest first.</small>
        {eventsError && <p role="status">{eventsError}</p>}
        {!eventsError && <Counters events={events} alerts={alerts} outcomes={approvalOutcomes} uploads={uploadRejections.length} uploadsLabel="Refused uploads" />}
        <h2>Alerts</h2>
        <AlertsTable alerts={alerts} allUsers />
      </section>
      <EventsPanel events={events} links={eventAlerts} outcomes={approvalOutcomes} alerts={alerts} allUsers />
      <ChatAttempts attempts={chatAttempts} allUsers />
      <section className="panel"><h2>Refused uploads</h2>
        <small>Time, user ID and rule only. User ID is empty when the request was refused before sign-in checks.</small>
        <div className="scroll"><table><thead><tr><th>Time</th><th>User ID</th><th>Code</th></tr></thead>
          <tbody>{uploadRejections.map((r, i) => <tr key={i}><td>{formatTime(r.timestamp)}</td><td>{r.user_id ?? '-'}</td><td>{r.code}</td></tr>)}</tbody>
        </table></div>
        {uploadRejections.length === 0 && <p>No refused uploads.</p>}
      </section>
    </>
  );
}
