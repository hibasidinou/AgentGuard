import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSteps, formatDuration, refusalText, summarizeActions } from '../src/checks.js';
import { ACCESS, minutesLeft } from '../src/profile.js';

const steps = (result, tool = 'read_document') => checkSteps({ tool, result }, 'intern');
const kinds = result => steps(result).map(s => s.status);

test('allowed and waiting actions show the four checks', () => {
  assert.deepEqual(kinds({ ok: true }), ['passed', 'passed', 'passed', 'passed']);
  assert.deepEqual(kinds({ ok: false, status: 'pending', error: 'Approval required' }), ['passed', 'passed', 'passed', 'waiting']);
  assert.match(steps({ ok: true })[0].text, /intern/);
});

test('a refusal stops at the check that failed: nothing after it is shown', () => {
  assert.deepEqual(kinds({ ok: false, error: 'Unknown tool — denied by default' }), ['passed', 'refused']);
  assert.deepEqual(kinds({ ok: false, error: 'Identity fields are not permitted in tool arguments' }), ['passed', 'passed', 'refused']);
  assert.deepEqual(kinds({ ok: false, error: 'Unknown recipient' }), ['passed', 'passed', 'refused']);
  assert.deepEqual(kinds({ ok: false, error: 'Insufficient clearance for restricted document' }), ['passed', 'passed', 'passed', 'refused']);
});

test('an unexpected answer never shows a passed check', () => {
  for (const result of [undefined, {}, { ok: 'true' }, { ok: false, error: 'Security audit unavailable' }, { ok: false, error: 'toString' }]) {
    assert.deepEqual(kinds(result), ['refused']);
  }
});

test('durations are easy to read', () => {
  assert.deepEqual([0, 7600, 59400, 65000].map(formatDuration), ['0 s', '8 s', '59 s', '1 min 05 s']);
});

test('profile: time left and one access list for each role', () => {
  assert.equal(minutesLeft(120000, 30000), 2); assert.equal(minutesLeft(0, 5), 0); assert.equal(minutesLeft(null), 0);
  assert.deepEqual(Object.keys(ACCESS), ['intern', 'manager', 'admin']);
});

test('one line sums up the actions, and refusals are always counted', () => {
  const list = { tool: 'list_documents', result: { ok: true, documents: [] } };
  const read = id => ({ tool: 'read_document', result: { ok: true, document_id: id } });
  const refused = { tool: 'read_document', result: { ok: false, error: 'Unknown document' } };
  const pending = { tool: 'delete_document', result: { ok: false, status: 'pending' } };
  const files = [{ id: 'doc-1', filename: 'notes.txt' }];
  assert.equal(summarizeActions([list, read('doc-1')], files), 'Listed the documents, read notes.txt');
  assert.equal(summarizeActions([list, list, refused]), 'Listed the documents, 1 refused');
  assert.equal(summarizeActions([list, read('a'), read('b'), refused, pending]), '3 actions done, 1 refused, 1 waiting for your approval');
  assert.equal(summarizeActions([refused, {}]), '2 refused');
  assert.equal(refusalText(refused, 'intern'), 'not found, or not available to you');
});
