import test from 'node:test';
import assert from 'node:assert/strict';
import { countActivity, levelsText } from '../src/counters.js';

test('tool calls of one message count as one request', () => {
  const counts = countActivity([
    { request_id: 'r1', action_id: 'a1', decision: 'ALLOW' },
    { request_id: 'r1', action_id: 'a2', decision: 'DENY' },
    { request_id: 'r2', action_id: 'a3', decision: 'REQUIRE_APPROVAL' },
  ], []);
  assert.equal(counts.requests, 2);
  assert.equal(counts.actions, 3);
  assert.equal(counts.blocked, 1);
});

test('alerts are counted per level, highest first', () => {
  const { alerts, levels } = countActivity([], [{ level: 'medium' }, { level: 'high' }, { level: 'high' }]);
  assert.equal(alerts, 3);
  assert.equal(levelsText(levels), '2 high, 1 medium');
  assert.equal(levelsText(countActivity([], []).levels), 'none');
});
