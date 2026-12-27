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
