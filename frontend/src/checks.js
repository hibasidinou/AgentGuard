/**
 * The checks behind one decision, in the gateway's order (AG-82). Built only from
 * the reason the server gives: a step is shown as passed only when that reason
 * proves it. An unknown file and someone else's file give the same steps (D4).
 */
import { describeAction, explainReason } from './format.js';

const REFUSED_BY_RULE = new Set(['Unknown document', 'Insufficient clearance for restricted document',
  'Modification not permitted', 'Read access denied by policy', 'List access denied by policy', 'Too many pending requests',
  'Manual approval required; updates disabled in MVP']);
const BAD_REQUEST = {
  'Invalid tool arguments': 'The request is not well formed',
  'Identity fields are not permitted in tool arguments': 'The request tries to choose its own user or role',
};

export function checkSteps(action, role) {
  const result = action?.result ?? {};
  const signedIn = { status: 'passed', text: `You are signed in as ${role}` };
  const known = { status: 'passed', text: 'This action exists in AgentGuard' };
  const wellFormed = { status: 'passed', text: 'The request is well formed' };
  if (result.ok === true) {
    return [signedIn, known, wellFormed, { status: 'passed', text: action.tool === 'list_documents'
      ? 'The rules allow the list, with only the documents you can see' : 'The rules allow you to read this document' }];
  }
  if (result.status === 'pending') {
    return [signedIn, known, wellFormed, { status: 'waiting', text: 'The rules ask for your approval first' }];
  }
  const reason = result.error;
  const refused = text => ({ status: 'refused', text });
  if (reason === 'Unknown tool — denied by default') return [signedIn, refused('This action does not exist in AgentGuard')];
  if (Object.hasOwn(BAD_REQUEST, reason ?? '')) return [signedIn, known, refused(BAD_REQUEST[reason])];
  // The server does not say if the name was badly written or if the user does not exist.
  if (reason === 'Unknown recipient') return [signedIn, known, refused('This recipient does not exist')];
  if (REFUSED_BY_RULE.has(reason)) return [signedIn, known, wellFormed, refused(`The rules say no: ${explainReason(reason)}`)];
  return [refused(`Stopped for safety: ${explainReason(reason)}`)];
}

/** Why an action was refused, in a few words: the check that failed. */
export function refusalText(action, role) {
  const text = checkSteps(action, role).at(-1).text.replace(/^The rules say no: /, '');
  return text.charAt(0).toLowerCase() + text.slice(1);
}

/** All the actions on one line: "Listed the documents, read notes.txt, 1 refused". */
export function summarizeActions(actions, documents = []) {
  const described = actions.map(a => ({ tool: a?.tool, ...describeAction(a, documents) }));
  const count = status => described.filter(a => a.status === status).length;
  const allowed = described.filter(a => a.status === 'allowed');
  let done = [...new Set(allowed.map(a => (a.tool === 'list_documents' ? 'listed the documents'
    : a.tool === 'read_document' && a.detail ? `read ${a.detail}` : `did: ${a.name}`)))];
  if (done.length > 2) done = [`${allowed.length} actions done`];
  if (count('refused')) done.push(`${count('refused')} refused`);
  if (count('pending')) done.push(`${count('pending')} waiting for your approval`);
  const text = done.join(', ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** "8 s", "1 min 05 s" */
export function formatDuration(ms) {
  const seconds = Math.max(0, Math.round(ms / 1000));
  return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${String(seconds % 60).padStart(2, '0')} s`;
}
