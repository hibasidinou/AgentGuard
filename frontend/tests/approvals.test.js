import test from 'node:test';
import assert from 'node:assert/strict';
import { answerNotice, describeApproval, timeLeft } from '../src/approvals.js';
import { describeAction, describeResult } from '../src/format.js';
import { APPROVAL_LOCK_MS, createSessionController } from '../src/session.js';

const json = (data, status = 200) => new Response(JSON.stringify(data), { status });
const flush = () => new Promise(resolve => setImmediate(resolve));
const item = { action_id: 'act-1', tool: 'read_document', arguments: { document_id: 'doc-1' }, filename: 'secret.txt',
  requester_id: 'alice', created_at: 1000, expires_at: 1600, status: 'pending' };

/** Signed-in controller on a fake server. `reply` answers the approval; the list then becomes empty. */
async function setup(t, { reply = () => json({ ok: true, status: 'executed' }), list = [item], role = 'intern' } = {}) {
  const calls = [];
  const timers = new Map();
  let waiting = list;
  const controller = createSessionController({
    schedule(run, delay) { const id = timers.size + 1; timers.set(id, { run, delay }); return id; },
    cancel(id) { timers.delete(id); },
    async fetcher(url, options) {
      const path = new URL(url).pathname;
      calls.push({ path, options });
      if (path === '/api/auth/login') return json({ access_token: 'a.b.c', token_type: 'bearer', expires_in: 1800 });
      if (path === '/api/auth/me') return json({ username: 'alice', role });
      if (path === '/api/events') return json({ events: [], alerts: [] });
      if (path === '/api/documents') return json({ documents: [] });
      if (path === '/api/approvals') return json({ approvals: waiting });
      if (path === '/api/auth/logout') return new Response(null, { status: 204 });
      if (path === '/api/simulate') return json({ ok: false, status: 'pending', error: 'Approval required' });
      if (path.startsWith('/api/approvals/')) {
        waiting = waiting.filter(a => !path.includes(`/${a.action_id}/`));
        return reply();
      }
      throw new Error('Unexpected path');
    },
  });
  t.after(() => controller.dispose());
  await controller.login('alice', 'test-only fictional password'); await flush();
  /** Let the short lock after an answer end. */
  const unlock = () => { for (const [id, timer] of [...timers]) if (timer.delay === APPROVAL_LOCK_MS) { timers.delete(id); timer.run(); } };
  return { controller, calls, unlock, snapshot: controller.getSnapshot, answers: () => calls.filter(c => c.path.startsWith('/api/approvals/')) };
}

test('each action shows what the server recorded', () => {
  assert.equal(describeApproval(item).target, 'secret.txt');
  assert.equal(describeApproval({ ...item, filename: null }).target, 'doc-1');
  const update = describeApproval({ ...item, tool: 'request_update', arguments: { document_id: 'doc-1', proposed_text: 'new' } });
  assert.equal(update.text, 'new');
  const message = describeApproval({ tool: 'send_message', arguments: { to: 'bob', subject: 'Hi', body: 'Full text' } });
  assert.deepEqual([message.target, message.subject, message.text], ['To: bob', 'Hi', 'Full text']);
});

test('an unknown action is never described as approvable', () => {
  for (const tool of ['format_disk', 'constructor', undefined]) assert.equal(describeApproval({ tool, arguments: {} }), null);
});

test('time left, then expired', () => {
  assert.equal(timeLeft(1600, 1000 * 1000), 'Expires in 10 min');
  assert.equal(timeLeft(1600, 1550 * 1000), 'Expires in less than 1 min');
  assert.equal(timeLeft(1600, 1600 * 1000), 'Expired');
  assert.equal(timeLeft(undefined, 0), 'Expired');
});

test('notice after an answer never claims a success that is not confirmed', () => {
  assert.match(answerNotice('delete_document', { ok: true, status: 200, data: { ok: true, status: 'executed' } }), /deleted/);
  assert.match(answerNotice('delete_document', { ok: true, status: 200, data: { ok: false, status: 'failed' } }), /failed/);
  assert.match(answerNotice('delete_document', { ok: true, status: 200, data: { ok: true, status: 'rejected' } }), /Nothing was done/);
  assert.match(answerNotice('delete_document', { ok: false, status: 404 }), /no longer/);
  assert.match(answerNotice('delete_document', { ok: false, status: 503 }), /not be confirmed/);
});

test('a pending action is not shown as a refusal', () => {
  const result = { ok: false, error: 'Approval required', status: 'pending', action_id: 'act-1' };
  const shown = describeAction({ tool: 'delete_document', result });
  assert.equal(shown.status, 'pending');
  assert.equal(shown.name, 'Delete a document');
  assert.match(describeResult(result), /Waiting for your approval/);
});

test('accepting sends only the ID, shows the content, and refreshes the lists', async t => {
  const f = await setup(t, { reply: () => json({ ok: true, status: 'executed', content: 'private text' }) });
  assert.deepEqual(f.snapshot().approvals, [item]);
  await f.controller.answerApproval('act-1', 'approve'); await flush();
  const [call] = f.answers();
  assert.equal(call.path, '/api/approvals/act-1/approve');
  assert.equal(call.options.method, 'POST');
  assert.equal(call.options.body, undefined);
  assert.equal(call.options.headers.Authorization, 'Bearer a.b.c');
  assert.equal(f.snapshot().approvalContent, 'private text');
  assert.deepEqual(f.snapshot().approvals, []);
  assert.equal(f.snapshot().approvalBusy, false);
  assert.ok(f.calls.filter(c => c.path === '/api/documents').length >= 2);
  f.controller.hideApprovalContent(); assert.equal(f.snapshot().approvalContent, null);
});

test('double click answers once; unknown request or decision sends nothing', async t => {
  const f = await setup(t);
  await Promise.all([f.controller.answerApproval('act-1', 'approve'), f.controller.answerApproval('act-1', 'approve')]);
  await f.controller.answerApproval('act-1', 'approve');
  await f.controller.answerApproval('other', 'approve');
  assert.equal(f.answers().length, 1);
  const g = await setup(t); await g.controller.answerApproval('act-1', 'delete'); assert.equal(g.answers().length, 0);
});

test('a server error is never retried and its text is not shown', async t => {
  const f = await setup(t, { reply: () => json({ detail: 'internal detail' }, 503) });
  await f.controller.answerApproval('act-1', 'approve'); await flush();
  assert.equal(f.answers().length, 1);
  assert.match(f.snapshot().approvalNotice, /not be confirmed/);
  assert.ok(!JSON.stringify(f.snapshot()).includes('internal detail'));
});

test('logout clears the requests and the confidential content', async t => {
  const f = await setup(t, { reply: () => json({ ok: true, status: 'executed', content: 'private text' }) });
  await f.controller.answerApproval('act-1', 'approve');
  const leaving = f.controller.logout();
  assert.equal(f.snapshot().approvalContent, null); assert.deepEqual(f.snapshot().approvals, []);
  await leaving;
});

test('expired session on an answer signs out', async t => {
  const f = await setup(t, { reply: () => json({}, 401) });
  await f.controller.answerApproval('act-1', 'approve');
  assert.equal(f.snapshot().status, 'anonymous'); assert.deepEqual(f.snapshot().approvals, []);
});

test('the list is refreshed after an action; the admin never asks for it', async t => {
  const f = await setup(t);
  const before = f.calls.filter(c => c.path === '/api/approvals').length;
  await f.controller.simulate('doc-1'); await flush();
  assert.equal(f.calls.filter(c => c.path === '/api/approvals').length, before + 1);
  const admin = await setup(t, { role: 'admin' });
  assert.ok(!admin.calls.some(c => c.path === '/api/approvals'));
});

test('hiding the content at once does not leave the other requests locked', async t => {
  const other = { ...item, action_id: 'act-2', tool: 'delete_document' };
  const f = await setup(t, { list: [item, other], reply: () => json({ ok: true, status: 'executed', content: 'private text' }) });
  await f.controller.answerApproval('act-1', 'approve'); await flush();
  f.controller.hideApprovalContent();
  assert.equal(f.snapshot().approvalLocked, true);
  await f.controller.answerApproval('act-2', 'approve');          // second click of a double click
  assert.equal(f.answers().length, 1);
  f.unlock();
  assert.equal(f.snapshot().approvalLocked, false);
  await f.controller.answerApproval('act-2', 'reject');
  assert.deepEqual(f.answers().map(c => c.path), ['/api/approvals/act-1/approve', '/api/approvals/act-2/reject']);
});

test('logout during the lock leaves the next session unlocked', async t => {
  const f = await setup(t);
  await f.controller.answerApproval('act-1', 'approve');
  assert.equal(f.snapshot().approvalLocked, true);
  await f.controller.logout(); f.unlock();
  assert.equal(f.snapshot().approvalLocked, false);
});
