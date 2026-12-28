import test from 'node:test';
import assert from 'node:assert/strict';
import { MAX_REVEAL_MS, WORD_MS, prefersReducedMotion, splitWords, visibleWords } from '../src/motion.js';

test('the words put back together give exactly the same text', () => {
  for (const text of ['One two', ' 1. a.txt\n2. b.txt\n\nDone! ', 'é', '   ', '']) assert.equal(splitWords(text).join(''), text);
});

test('the answer grows, never goes back, and is always complete in the end', () => {
  let last = 0;
  for (let ms = 0; ms <= 10 * WORD_MS; ms += 7) { const n = visibleWords(ms, 10); assert.ok(n >= last && n >= 1 && n <= 10); last = n; }
  assert.equal(visibleWords(10 * WORD_MS, 10), 10); assert.equal(visibleWords(0, 0), 0);
});

test('a very long answer is complete after the maximum time', () => {
  assert.ok(visibleWords(MAX_REVEAL_MS / 2, 5000) < 5000);
  assert.equal(visibleWords(MAX_REVEAL_MS, 5000), 5000);
});

test('the reduced motion setting is respected', () => {
  assert.equal(prefersReducedMotion(), false);
  globalThis.matchMedia = query => ({ matches: query.includes('reduce') });
  assert.equal(prefersReducedMotion(), true); delete globalThis.matchMedia;
});
