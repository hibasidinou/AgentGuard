import test from 'node:test';
import assert from 'node:assert/strict';
import { readTheme, saveTheme } from '../src/theme.js';

const memory = (data = {}) => ({ getItem: key => data[key] ?? null, setItem: (key, value) => { data[key] = value; }, data });
const blocked = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); } };

test('first visit follows the computer, then the choice is kept', () => {
  const storage = memory();
  assert.equal(readTheme(storage, true), 'dark'); assert.equal(readTheme(storage, false), 'light');
  saveTheme(storage, 'light');
  assert.equal(readTheme(storage, true), 'light'); assert.deepEqual(Object.values(storage.data), ['light']);
});

test('an unknown value or a blocked storage never breaks the page', () => {
  assert.equal(readTheme(memory({ 'agentguard-theme': 'x' }), true), 'dark');
  assert.equal(readTheme(blocked, false), 'light'); assert.doesNotThrow(() => saveTheme(blocked, 'dark'));
});
