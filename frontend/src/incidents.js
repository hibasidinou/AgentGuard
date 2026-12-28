/** Pure helpers of the events table and the timeline (AG-42). Display only:
 * the decision, the alerts and the levels all come from the server. */

export const DECISIONS = { ALLOW: 'Allowed', DENY: 'Blocked', REQUIRE_APPROVAL: 'Approval required' };
/** What happened to a request after the gateway's decision, from the approval log (AG-44). */
export const OUTCOMES = {
  executed: 'accepted, done', failed: 'accepted, but the action failed', approved: 'accepted',
  rejected: 'refused by the user', expired: 'expired without an answer',
};
export const LEVELS = ['none', 'low', 'medium', 'high', 'critical'];
export const ROLES = ['intern', 'manager', 'admin'];
export const NO_FILTER = { role: '', decision: '', level: '' };
// The log has no session ID on purpose. A period is the activity of one user
// without a break longer than a session can last (30 minutes).
export const PERIOD_GAP_MS = 30 * 60 * 1000;

/** Attach to each event its alerts (`event_alerts`) and its outcome (`approval_outcomes`), both from the server. */
export function linkAlerts(events, links, outcomes) {
  return events.map(event => {
    const link = links && Object.hasOwn(links, event.action_id) ? links[event.action_id] : null;
    return { ...event, alert_rules: Array.isArray(link?.rules) ? link.rules : [], alert_level: link?.level ?? null,
      outcome: outcomes && Object.hasOwn(outcomes, event.action_id) ? outcomes[event.action_id] : null };
  });
}

export function levelOf(event) {
  return LEVELS.includes(event.alert_level) ? event.alert_level : 'none';
}

export function decisionText(event) { return DECISIONS[event.decision] ?? 'Unknown'; }

/** "accepted, done"… for an action that needed an approval; empty for the others. */
export function outcomeText(event) {
  if (event.decision !== 'REQUIRE_APPROVAL') return '';
  return Object.hasOwn(OUTCOMES, event.outcome ?? '') ? OUTCOMES[event.outcome] : 'no answer yet';
}

/** Local time, always written the same way: 2026-12-19 14:05:09. */
export function formatTime(timestamp) {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return '-';
  const two = value => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())} `
    + `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
}

export function matchesFilters(event, { role, decision, level }) {
  return (!role || event.session_role === role)
    && (!decision || event.decision === decision)
    && (!level || levelOf(event) === level);
}

/**
 * Rebuild what each user did, from events received newest first.
 * Returns the periods, newest first; inside a period, the requests and their
 * events are in the order they happened. One chat message is one request.
 */
export function buildPeriods(events, gap = PERIOD_GAP_MS) {
  const periods = [];
  const latest = new Map(); // actor -> current period
  const ordered = [...events].reverse()
    .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  for (const event of ordered) {
    const at = Date.parse(event.timestamp);
    let period = latest.get(event.actor_id);
    if (!period || at - Date.parse(period.end) > gap) {
      period = { id: `${event.actor_id}-${event.action_id}`, actor: event.actor_id, role: event.session_role,
        start: event.timestamp, end: event.timestamp, level: 'none', rules: [], events: [], requests: [] };
      latest.set(event.actor_id, period);
      periods.push(period);
    }
    period.end = event.timestamp;
    period.events.push(event);
    if (LEVELS.indexOf(levelOf(event)) > LEVELS.indexOf(period.level)) period.level = levelOf(event);
    for (const rule of event.alert_rules ?? []) if (!period.rules.includes(rule)) period.rules.push(rule);
    let request = period.requests.find(r => r.id === event.request_id);
    if (!request) { request = { id: event.request_id, events: [] }; period.requests.push(request); }
    request.events.push(event);
  }
  for (const period of periods) period.rules.sort();
  return periods.sort((a, b) => Date.parse(b.end) - Date.parse(a.end));
}

/** Periods with at least one matching event, shown whole so the context stays. */
export function filterPeriods(periods, filters) {
  return periods.filter(period => period.events.some(event => matchesFilters(event, filters)));
}
