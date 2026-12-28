import React from 'react';
import { blockedReasons, decisionsByUser } from '../counters.js';

const PARTS = [['allowed', 'Allowed'], ['blocked', 'Blocked'], ['waiting', 'Approval required']];

/** Two small charts for the admin (AG-82). Every value is also written as text. */
export default function ActivityCharts({ events }) {
  const users = decisionsByUser(events);
  const reasons = blockedReasons(events);
  const mostActions = Math.max(1, ...users.map(u => u.total));
  const mostBlocked = Math.max(1, ...reasons.map(r => r.count));
  return (
    <div className="cols">
      <section className="card"><h2>Actions of each user</h2>
        {users.length === 0 ? <p>No activity yet.</p> : <>
          <ul className="legend">{PARTS.map(([key, label]) => <li key={key}><span className={`swatch ${key}`} />{label}</li>)}</ul>
          <ul className="bars">{users.map(u => {
            const parts = PARTS.filter(([key]) => u[key] > 0);
            const text = parts.map(([key, label]) => `${u[key]} ${label.toLowerCase()}`).join(', ');
            return <li key={u.user}><span className="bar-label">{u.user}<strong>{u.total}</strong></span>
              <span className="bar" title={text} style={{ width: `${100 * u.total / mostActions}%` }}>
                {parts.map(([key]) => <span key={key} className={key} style={{ flexGrow: u[key] }} />)}</span>
              <small>{text}</small></li>;
          })}</ul></>}
      </section>
      <section className="card"><h2>Why actions were blocked</h2>
        {reasons.length === 0 ? <p>Nothing was blocked.</p> : (
          <ul className="bars">{reasons.map(r => (
            <li key={r.reason}><span className="bar-label">{r.reason}<strong>{r.count}</strong></span>
              <span className="bar" style={{ width: `${100 * r.count / mostBlocked}%` }}><span className="single" /></span></li>))}</ul>)}
      </section>
    </div>
  );
}
