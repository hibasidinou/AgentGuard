import React, { useMemo, useState } from 'react';
import { DECISIONS, LEVELS, NO_FILTER, ROLES, buildPeriods, filterPeriods, linkAlerts, matchesFilters } from '../incidents.js';
import EventsTable from './EventsTable.jsx';
import Timeline from './Timeline.jsx';

/** Filters shared by the events table and the timeline (AG-42). */
export default function EventsPanel({ events, links, outcomes, alerts, documents = [], allUsers = false }) {
  const [filters, setFilters] = useState(NO_FILTER);
  const linked = useMemo(() => linkAlerts(events, links, outcomes), [events, links, outcomes]);
  const periods = useMemo(() => buildPeriods(linked), [linked]);
  const shown = linked.filter(event => matchesFilters(event, filters));
  const set = name => event => setFilters({ ...filters, [name]: event.target.value });
  return (
    <>
      <section className="panel"><h2>Events</h2>
        <div className="filters">
          {allUsers && <label>Role<select value={filters.role} onChange={set('role')}>
            <option value="">All roles</option>{ROLES.map(r => <option key={r} value={r}>{r}</option>)}</select></label>}
          <label>Decision<select value={filters.decision} onChange={set('decision')}>
            <option value="">All decisions</option>{Object.entries(DECISIONS).map(([code, text]) => <option key={code} value={code}>{text}</option>)}</select></label>
          <label>Priority<select value={filters.level} onChange={set('level')}>
            <option value="">All priorities</option>{LEVELS.map(l => <option key={l} value={l}>{l === 'none' ? 'no alert' : l}</option>)}</select></label>
          <button type="button" className="secondary" onClick={() => setFilters(NO_FILTER)}>Reset</button>
          <small role="status">{shown.length} of {events.length} events</small>
        </div>
        <EventsTable events={shown} documents={documents} allUsers={allUsers} />
      </section>
      <section className="panel"><h2>Timeline</h2>
        <small>Activity of one user without a 30-minute break, oldest step first. The filters keep every period with a matching event and show it whole.</small>
        <Timeline periods={filterPeriods(periods, filters)} alerts={alerts} documents={documents} />
      </section>
    </>
  );
}
