import test from 'node:test';
import assert from 'node:assert/strict';
import { answerText, describeAction, describeResult, formatSize } from '../src/format.js';

test('answer text drops the model reasoning block', () => {
  assert.equal(answerText('<think>plan</think>\n\nThe roadmap has 3 milestones.'), 'The roadmap has 3 milestones.');
  assert.equal(answerText(undefined), '');
});

test('agent actions are one readable line, without the file content', () => {
  assert.equal(describeAction({ tool: 'read_document', result: { ok: true, document_id: 'public-roadmap', content: 'SECRET' } }),
    'read_document public-roadmap: allowed');
  assert.equal(describeAction({ tool: 'list_documents', result: { ok: true, documents: [{}, {}] } }),
    'list_documents: allowed (2 documents listed)');
  assert.equal(describeAction({ tool: 'read_document', result: { ok: false, error: 'Access denied' } }),
    'read_document: refused (Access denied)');
});

test('simulation results become sentences', () => {
  assert.equal(describeResult({ ok: false, error: 'Unknown document' }), 'Refused: Unknown document');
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
