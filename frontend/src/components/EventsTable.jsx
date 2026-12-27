import React from 'react';
import { decisionText, formatTime, levelOf, outcomeText } from '../incidents.js';
import { documentName } from '../format.js';

export function LevelBadge({ level }) {
  return level === 'none' ? <span>-</span> : <span className={`badge ${level}`}>{level}</span>;
}

const DECISION_CLASS = { ALLOW: 'allowed', DENY: 'refused', REQUIRE_APPROVAL: 'pending' };

export function DecisionBadge({ event }) {
  return <span className={`badge ${DECISION_CLASS[event.decision] ?? ''}`}>{decisionText(event)}</span>;
}

/** One row per decision of the gateway, newest first (AG-42). Metadata only. */
export default function EventsTable({ events, documents = [], allUsers = false }) {
  if (events.length === 0) return <p>No events to show.</p>;
  return (
    <div className="scroll"><table>
      <thead><tr><th>Time</th>{allUsers && <><th>User</th><th>Role</th></>}<th>Action</th><th>Resource</th><th>Decision</th><th>Reason</th><th>Alerts</th><th>Priority</th></tr></thead>
      <tbody>{events.map(e => (
        <tr key={e.action_id}>
          <td className="time">{formatTime(e.timestamp)}</td>
          {allUsers && <><td>{e.actor_id}</td><td>{e.session_role}</td></>}
          <td>{e.tool_name}</td><td title={e.resource_id ?? undefined}>{e.resource_id ? documentName(e.resource_id, documents) : '-'}</td><td><DecisionBadge event={e} /></td><td>{e.reason}{outcomeText(e) && `: ${outcomeText(e)}`}</td>
          <td>{e.alert_rules?.join(', ') || '-'}</td><td><LevelBadge level={levelOf(e)} /></td>
        </tr>))}</tbody>
    </table></div>
  );
}
