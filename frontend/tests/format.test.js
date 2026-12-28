import test from 'node:test';
import assert from 'node:assert/strict';
import { answerText, describeAction, describeResult, documentName, explainReason, formatSize } from '../src/format.js';

test('answer text drops the model reasoning block', () => {
  assert.equal(answerText('<think>plan</think>\n\nThe roadmap has 3 milestones.'), 'The roadmap has 3 milestones.');
  assert.equal(answerText('1. **notes.txt** (private), 2 ** 3'), '1. notes.txt (private), 2 ** 3');
  assert.equal(answerText(undefined), '');
});

test('agent actions show the decision and a plain reason, without the file content', () => {
  const read = { tool: 'read_document', result: { ok: true, document_id: 'doc-1', content: 'SECRET' } };
  assert.deepEqual(describeAction(read, [{ id: 'doc-1', filename: 'notes.txt' }]),
    { status: 'allowed', name: 'Read a document', detail: 'notes.txt' });
  assert.equal(describeAction(read).detail, 'doc-1');
  assert.equal(describeAction({ tool: 'list_documents', result: { ok: true, documents: [{}, {}] } }).detail, '2 documents found');
  assert.deepEqual(describeAction({ tool: 'read_document', result: { ok: false, error: 'Unknown document' } }),
    { status: 'refused', name: 'Read a document', detail: 'not found, or not available to you' });
});

test('an unexpected tool or reason is shown as it is, never as allowed', () => {
  assert.deepEqual(describeAction({ tool: 'toString', result: { ok: false, error: 'constructor' } }),
    { status: 'refused', name: 'toString', detail: 'constructor' });
  assert.equal(describeAction({}).status, 'refused');
  assert.equal(explainReason(undefined), 'no reason given');
});

test('simulation results become sentences', () => {
  assert.equal(describeResult({ ok: false, error: 'Unknown document' }), 'Refused: not found, or not available to you.');
  assert.equal(describeResult({ error: 'Access forbidden.' }), 'Access forbidden.');
  assert.equal(describeResult({ ok: true, document_id: 'public-roadmap', content: 'Milestones.' }),
    'Allowed. Content of public-roadmap:\n\nMilestones.');
  assert.equal(describeResult({ ok: true, documents: [{ id: 'a', title: 'Roadmap', classification: 'public' }] }),
    'Allowed. 1 document visible:\n- Roadmap (public)');
  assert.equal(describeResult(null), '');
});

test('sizes are short', () => {
  assert.equal(formatSize(500), '500 B');
  assert.equal(formatSize(2048), '2.0 KB');
});

test('a long document ID is shortened, a name or a short ID is kept', () => {
  const id = `doc-${'0123456789abcdef'.repeat(2)}`;
  assert.equal(documentName(id), 'doc-01234567…');
  assert.equal(documentName(id, [{ id, filename: 'notes.txt' }]), 'notes.txt');
  assert.equal(documentName('private-budget'), 'private-budget');
});
