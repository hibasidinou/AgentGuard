import React from 'react';
import { countActivity, levelsText } from '../counters.js';

function Counter({ value, label, detail }) {
  return <div className="counter"><strong>{value}</strong><span>{label}</span><small>{detail}</small></div>;
}

/** Summary of the recent activity (AG-44). `uploads` is already counted by the caller. */
export default function Counters({ events, alerts, outcomes, uploads, uploadsLabel }) {
  const counts = countActivity(events, alerts, outcomes);
  return (
    <div className="counters">
      <Counter value={counts.requests} label="Requests" detail={`${counts.actions} tool actions`} />
      <Counter value={counts.blocked} label="Blocked actions" detail={`out of ${counts.actions}`} />
      <Counter value={counts.alerts} label="Alerts" detail={levelsText(counts.levels)} />
      <Counter value={counts.confidentialReads.asked} label="Confidential reads asked" detail={`${counts.confidentialReads.done} approved and opened`} />
      <Counter value={counts.deletions.asked} label="Deletions asked" detail={`${counts.deletions.done} approved and done`} />
      <Counter value={uploads} label={uploadsLabel} detail="text files" />
    </div>
  );
}
