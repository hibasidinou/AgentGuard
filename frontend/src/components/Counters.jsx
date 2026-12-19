import React from 'react';
import { countActivity, levelsText } from '../counters.js';

function Counter({ value, label, detail }) {
  return <div className="counter"><strong>{value}</strong><span>{label}</span><small>{detail}</small></div>;
}

/** Summary of the recent activity (AG-44). `uploads` is already counted by the caller. */
export default function Counters({ events, alerts, uploads, uploadsLabel }) {
  const counts = countActivity(events, alerts);
  return (
    <div className="counters">
      <Counter value={counts.requests} label="Requests" detail={`${counts.actions} tool actions`} />
      <Counter value={counts.blocked} label="Blocked actions" detail={`out of ${counts.actions}`} />
      <Counter value={counts.alerts} label="Alerts" detail={levelsText(counts.levels)} />
      <Counter value={uploads} label={uploadsLabel} detail="text files" />
    </div>
  );
}
