import React from 'react';

/**
 * Audit screen of the admin (AG-78): global log, every alert, refused uploads.
 * Shown only when the server says the role is admin; the server also refuses
 * the global view to every other role, so hiding it here is not the protection.
 * Only metadata is shown: never a file content, a file name or a token.
 */
export default function AuditLog({ controller, state }) {
  const { events, alerts, uploadRejections, eventsBusy, eventsError } = state;
  return (
    <>
      <section className="panel">
        <div className="row"><h2>Audit log (all users)</h2><button className="secondary" disabled={eventsBusy} onClick={() => void controller.loadEvents()}>Refresh</button></div>
        <small>Admin only. Real decisions and reasons, newest first.</small>
        {eventsError && <p role="status">{eventsError}</p>}
        <h2>Alerts</h2>
        {alerts.length === 0 ? <p>No alerts.</p> : (
          <div className="scroll"><table><thead><tr><th>Rule</th><th>Level</th><th>Severity</th><th>User</th><th>Reason</th><th>Count</th><th>First seen</th><th>Last seen</th></tr></thead>
            <tbody>{alerts.map((a, i) => <tr key={i}><td>{a.rule}</td><td>{a.level}</td><td>{a.severity}</td><td>{a.actor}</td><td>{a.reason}</td><td>{a.count}</td><td>{a.first_seen}</td><td>{a.last_seen}</td></tr>)}</tbody>
          </table></div>
        )}
      </section>
      <section className="panel"><h2>Tool calls</h2>
        <div className="scroll"><table><thead><tr><th>Time</th><th>User</th><th>Role</th><th>Tool</th><th>Target</th><th>Decision</th><th>Reason code</th></tr></thead>
          <tbody>{events.map((e, i) => <tr key={i}><td>{e.timestamp}</td><td>{e.actor_id}</td><td>{e.session_role}</td><td>{e.tool_name}</td><td>{e.resource_id ?? '-'}</td><td>{e.decision}</td><td>{e.reason_code}</td></tr>)}</tbody>
        </table></div>
        {events.length === 0 && <p>No events yet.</p>}
      </section>
      <section className="panel"><h2>Refused uploads</h2>
        <small>Time, user ID and rule only. User ID is empty when the request was refused before sign-in checks.</small>
        <div className="scroll"><table><thead><tr><th>Time</th><th>User ID</th><th>Code</th></tr></thead>
          <tbody>{uploadRejections.map((r, i) => <tr key={i}><td>{r.timestamp}</td><td>{r.user_id ?? '-'}</td><td>{r.code}</td></tr>)}</tbody>
        </table></div>
        {uploadRejections.length === 0 && <p>No refused uploads.</p>}
      </section>
    </>
  );
}
