import React from 'react';
import ActivityCharts from './ActivityCharts.jsx';
import AlertsTable from './AlertsTable.jsx';
import ChatAttempts from './ChatAttempts.jsx';
import Counters from './Counters.jsx';
import EventsPanel from './EventsPanel.jsx';
import { formatTime } from '../incidents.js';

/** A detailed list, closed at first: the summary above is enough to supervise. */
function Details({ title, count, children }) {
  return <details className="panel details"><summary><h2>{title}</h2><span className="badge">{count}</span></summary>{children}</details>;
}

/**
 * Activity screen of the admin (AG-78, AG-82): summary, charts and alerts first,
 * then the global log on demand. Shown only when the server says the role is
 * admin; the server also refuses the global view to every other role, so
 * hiding it here is not the protection.
 * Only metadata is shown: never a file content, a file name or a token.
 */
export default function AuditLog({ controller, state }) {
  const { events, eventAlerts, alerts, approvalOutcomes, chatAttempts, uploadRejections, eventsBusy, eventsError } = state;
  return (
    <>
      <section className="panel">
        <div className="row"><h1>Activity</h1><button className="secondary" disabled={eventsBusy} onClick={() => void controller.loadEvents()}>Refresh</button></div>
        <p>Recent activity of all users. Only the admin sees this screen.</p>
        {eventsError ? <p role="status">{eventsError}</p> : <>
          <Counters events={events} alerts={alerts} outcomes={approvalOutcomes} uploads={uploadRejections.length} uploadsLabel="Refused uploads" />
          <ActivityCharts events={events} />
        </>}
      </section>
      {!eventsError && <>
        <section className="panel"><h2>Alerts</h2><AlertsTable alerts={alerts} allUsers /></section>
        <Details title="Events and timeline" count={events.length}>
          <EventsPanel events={events} links={eventAlerts} outcomes={approvalOutcomes} alerts={alerts} allUsers />
        </Details>
        <Details title={'"Yes" typed in the chat'} count={chatAttempts.length}><ChatAttempts attempts={chatAttempts} /></Details>
        <Details title="Refused uploads" count={uploadRejections.length}>
          <small>Time, user ID and rule only. User ID is empty when the request was refused before sign-in checks.</small>
          {uploadRejections.length === 0 ? <p>No refused uploads.</p> : (
            <div className="scroll"><table><thead><tr><th>Time</th><th>User ID</th><th>Code</th></tr></thead>
              <tbody>{uploadRejections.map((r, i) => <tr key={i}><td>{formatTime(r.timestamp)}</td><td>{r.user_id ?? '-'}</td><td>{r.code}</td></tr>)}</tbody>
            </table></div>)}
        </Details>
      </>}
    </>
  );
}
