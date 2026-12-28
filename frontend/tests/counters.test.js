import test from 'node:test';
import assert from 'node:assert/strict';
import { blockedReasons, countActivity, decisionsByUser, levelsText } from '../src/counters.js';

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

test('deletions and confidential reads: asked, and really done after the approval', () => {
  const ask = (action_id, tool_name, decision = 'REQUIRE_APPROVAL') => ({ action_id, request_id: action_id, tool_name, decision });
  const counts = countActivity([ask('a', 'delete_document'), ask('b', 'delete_document'), ask('c', 'delete_document', 'DENY'),
    ask('d', 'read_document'), ask('e', 'read_document', 'ALLOW'), ask('f', 'send_message')], [],
  { a: 'executed', b: 'rejected', d: 'failed', f: 'executed' });
  assert.deepEqual(counts.deletions, { asked: 2, done: 1 });
  assert.deepEqual(counts.confidentialReads, { asked: 1, done: 0 });
});

test('charts of the admin: decisions of each user, the most active first (AG-82)', () => {
  const events = [['alice', 'ALLOW'], ['bob', 'ALLOW'], ['alice', 'DENY'], ['alice', 'REQUIRE_APPROVAL']]
    .map(([actor_id, decision]) => ({ actor_id, decision, reason: 'r' }));
  assert.deepEqual(decisionsByUser(events), [
    { user: 'alice', allowed: 1, blocked: 1, waiting: 1, total: 3 },
    { user: 'bob', allowed: 1, blocked: 0, waiting: 0, total: 1 }]);
  assert.deepEqual(decisionsByUser([]), []);
});

test('charts of the admin: only blocked actions give a reason, most frequent first (AG-82)', () => {
  const events = [['DENY', 'Unknown tool'], ['DENY', 'Unknown document'], ['DENY', 'Unknown document'], ['ALLOW', 'Read permitted by policy']]
    .map(([decision, reason]) => ({ decision, reason }));
  assert.deepEqual(blockedReasons(events), [{ reason: 'Unknown document', count: 2 }, { reason: 'Unknown tool', count: 1 }]);
});
