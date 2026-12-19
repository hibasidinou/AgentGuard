import React from 'react';
import { formatTime } from '../incidents.js';
import { LevelBadge } from './EventsTable.jsx';

/** Alerts computed by the server, one row per rule and user (AG-44). */
export default function AlertsTable({ alerts, allUsers = false }) {
  if (alerts.length === 0) return <p>No alerts.</p>;
  return (
    <div className="scroll"><table>
      <thead><tr><th>Level</th>{allUsers && <><th>Severity</th><th>User</th></>}<th>Rule</th><th>Reason</th><th>Count</th><th>First seen</th><th>Last seen</th></tr></thead>
      <tbody>{alerts.map(a => (
        <tr key={`${a.actor}-${a.rule}`}>
          <td><LevelBadge level={a.level} /></td>
          {allUsers && <><td>{a.severity}</td><td>{a.actor}</td></>}
          <td>{a.rule}</td><td>{a.reason}</td><td>{a.count}</td>
          <td>{formatTime(a.first_seen)}</td><td>{formatTime(a.last_seen)}</td>
        </tr>))}</tbody>
    </table></div>
  );
}
