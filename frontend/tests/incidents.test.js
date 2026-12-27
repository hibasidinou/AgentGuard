import test from 'node:test';
import assert from 'node:assert/strict';
import { NO_FILTER, buildPeriods, decisionText, filterPeriods, formatTime, levelOf, linkAlerts, matchesFilters, outcomeText } from '../src/incidents.js';

let n = 0;
const event = (minute, changes = {}) => ({
  timestamp: new Date(Date.UTC(2026, 11, 19, 9, minute)).toISOString(), request_id: `req-${minute}`,
  action_id: `act-${++n}`, actor_id: 'alice', session_role: 'intern', tool_name: 'read_document',
  resource_id: null, decision: 'ALLOW', reason: 'ok', alert_rules: [], alert_level: null, ...changes });
const denied = { decision: 'DENY', alert_rules: ['A1'], alert_level: 'high', outcome: null };

test('filters combine role, decision and level', () => {
  const blocked = event(0, denied);
  assert.ok(matchesFilters(blocked, NO_FILTER));
  assert.ok(matchesFilters(blocked, { role: 'intern', decision: 'DENY', level: 'high' }));
  assert.ok(!matchesFilters(blocked, { ...NO_FILTER, role: 'manager' }));
  assert.ok(!matchesFilters(blocked, { ...NO_FILTER, decision: 'ALLOW' }));
  assert.ok(!matchesFilters(blocked, { ...NO_FILTER, level: 'critical' }));
  assert.ok(matchesFilters(event(0), { ...NO_FILTER, level: 'none' }));
});

test('alerts are attached by action_id only', () => {
  const [linked, plain] = linkAlerts([{ action_id: 'a' }, { action_id: 'toString' }],
    { a: { rules: ['A1'], level: 'high' } });
  assert.deepEqual(linked, { action_id: 'a', alert_rules: ['A1'], alert_level: 'high', outcome: null });
  assert.deepEqual(plain, { action_id: 'toString', alert_rules: [], alert_level: null, outcome: null });
  assert.equal(linkAlerts([{ action_id: 'a' }], undefined)[0].alert_level, null);
});

test('an incident is rebuilt in order, with its requests, rules and highest level', () => {
  const first = event(0, { tool_name: 'list_documents', request_id: 'req-a' });
  const second = event(1, { ...denied, request_id: 'req-a' });
  const third = event(5, { ...denied, alert_rules: ['A2', 'A1'], alert_level: 'critical', request_id: 'req-b' });
  const [period, ...others] = buildPeriods([third, second, first]); // newest first, like the server
  assert.equal(others.length, 0);
  assert.deepEqual(period.requests.map(r => r.events.map(e => e.action_id)),
    [[first.action_id, second.action_id], [third.action_id]]);
  assert.deepEqual(period.rules, ['A1', 'A2']);
  assert.equal(period.level, 'critical');
  assert.equal(period.start, first.timestamp);
  assert.equal(period.end, third.timestamp);
});

test('users are never mixed and a long break starts a new period', () => {
  const periods = buildPeriods([event(50), event(20, { actor_id: 'bob' }), event(19), event(0)].map(e => e));
  assert.deepEqual(periods.map(p => [p.actor, p.events.length]), [['alice', 1], ['bob', 1], ['alice', 2]]);
  assert.equal(buildPeriods([event(30), event(0)]).length, 1); // exactly 30 minutes: same period
});

test('same timestamp keeps the order of the log', () => {
  const a = event(0), b = event(0);
  assert.deepEqual(buildPeriods([b, a])[0].events, [a, b]);
});

test('a filtered period is kept whole', () => {
  const periods = buildPeriods([event(1, denied), event(0)]);
  const kept = filterPeriods(periods, { ...NO_FILTER, decision: 'DENY' });
  assert.equal(kept[0].events.length, 2);
  assert.equal(filterPeriods(periods, { ...NO_FILTER, level: 'critical' }).length, 0);
});

test('unexpected values stay readable', () => {
  assert.equal(levelOf({ alert_level: 'huge' }), 'none');
  assert.equal(decisionText({ decision: 'OTHER' }), 'Unknown');
  assert.equal(formatTime('nope'), '-');
  assert.match(formatTime('2026-12-19T09:00:00Z'), /^2026-12-\d\d \d\d:\d\d:00$/);
});

test('a request shows how it ended, or that there is no answer yet', () => {
  const events = ['a', 'b', 'toString'].map(action_id => ({ action_id, decision: 'REQUIRE_APPROVAL' }));
  assert.deepEqual(linkAlerts(events, {}, { a: 'executed', b: 'rejected' }).map(outcomeText), ['accepted, done', 'refused by the user', 'no answer yet']);
  assert.deepEqual(linkAlerts(events, {}, undefined).map(outcomeText), ['no answer yet', 'no answer yet', 'no answer yet']);
  assert.equal(outcomeText({ decision: 'REQUIRE_APPROVAL', outcome: 'constructor' }), 'no answer yet');
  assert.equal(outcomeText({ decision: 'DENY' }), '');
});
