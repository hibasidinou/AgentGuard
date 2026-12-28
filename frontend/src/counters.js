/** Counters shown above the activity (AG-44). Computed from the events and the
 * alerts the server already sent, so they count the recent log, not all time. */

const ALERT_LEVELS = ['critical', 'high', 'medium', 'low'];

/** Actions that needed an approval, and how many were really done after it. */
function countApprovals(events, outcomes, tool) {
  const asked = events.filter(e => e.tool_name === tool && e.decision === 'REQUIRE_APPROVAL');
  return { asked: asked.length, done: asked.filter(e => outcomes[e.action_id] === 'executed').length };
}

export function countActivity(events, alerts, outcomes = {}) {
  const levels = Object.fromEntries(ALERT_LEVELS.map(level => [level, 0]));
  for (const alert of alerts) if (Object.hasOwn(levels, alert.level)) levels[alert.level] += 1;
  return {
    // One chat message can make several tool calls: they share one request_id.
    requests: new Set(events.map(e => e.request_id ?? e.action_id)).size,
    actions: events.length,
    blocked: events.filter(e => e.decision === 'DENY').length,
    // Only a confidential file needs an approval to be read.
    confidentialReads: countApprovals(events, outcomes, 'read_document'),
    deletions: countApprovals(events, outcomes, 'delete_document'),
    alerts: alerts.length,
    levels,
  };
}

/** "2 high, 1 medium": only the levels that have at least one alert. */
export function levelsText(levels) {
  return ALERT_LEVELS.filter(level => levels[level] > 0)
    .map(level => `${levels[level]} ${level}`).join(', ') || 'none';
}

/** For the admin's charts (AG-82): decisions of each user, the most active first. */
export function decisionsByUser(events) {
  const users = new Map();
  for (const event of events) {
    const row = users.get(event.actor_id) ?? { user: event.actor_id, allowed: 0, blocked: 0, waiting: 0, total: 0 };
    if (event.decision === 'ALLOW') row.allowed += 1;
    else if (event.decision === 'DENY') row.blocked += 1;
    else row.waiting += 1;
    row.total += 1;
    users.set(event.actor_id, row);
  }
  return [...users.values()].sort((a, b) => b.total - a.total || a.user.localeCompare(b.user));
}

/** Why actions were blocked, the most frequent reason first. */
export function blockedReasons(events) {
  const reasons = new Map();
  for (const event of events) {
    if (event.decision === 'DENY') reasons.set(event.reason, (reasons.get(event.reason) ?? 0) + 1);
  }
  return [...reasons].map(([reason, count]) => ({ reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}
