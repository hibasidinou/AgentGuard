import React from 'react';
import { formatTime, levelOf, outcomeText } from '../incidents.js';
import { documentName } from '../format.js';
import { DecisionBadge, LevelBadge } from './EventsTable.jsx';

/**
 * What each user did, step by step, with the related alerts (AG-42).
 * One block per period of activity of one user; inside it, one group per
 * request (one chat message or one simulation), in the order it happened.
 */
export default function Timeline({ periods, alerts, documents = [] }) {
  if (periods.length === 0) return <p>No activity to show.</p>;
  // Open the newest period with an alert, or else the newest one.
  const opened = periods.find(period => period.level !== 'none') ?? periods[0];
  return periods.map(period => (
    <details className="period" key={period.id} open={period === opened}>
      <summary><strong>{period.actor}</strong> ({period.role}) · {formatTime(period.start)} → {formatTime(period.end).slice(11)} · {period.events.length} action{period.events.length > 1 ? 's' : ''}
        {period.level !== 'none' && <LevelBadge level={period.level} />}</summary>
      {alerts.filter(a => a.actor === period.actor && period.rules.includes(a.rule)).map(a => (
        <p key={a.rule}><LevelBadge level={a.level} /> {a.rule}: {a.reason} ({a.count} in total)</p>))}
      {period.requests.map((request, i) => (
        <div key={request.id}><h3>Request {i + 1}</h3>
          <ol>{request.events.map(e => (
            <li key={e.action_id} className={e.decision === 'DENY' ? 'deny' : undefined}>
              <time dateTime={e.timestamp}>{formatTime(e.timestamp).slice(11)}</time>
              {e.tool_name}{e.resource_id ? ` ${documentName(e.resource_id, documents)}` : ''} <DecisionBadge event={e} />
              {e.decision !== 'ALLOW' && ` (${outcomeText(e) || e.reason})`}
              {levelOf(e) !== 'none' && <> · {e.alert_rules.join(', ')} <LevelBadge level={levelOf(e)} /></>}
            </li>))}</ol>
        </div>))}
    </details>
  ));
}
