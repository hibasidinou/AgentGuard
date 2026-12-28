/** Turn backend results into plain sentences for the dashboard (AG-41: no raw JSON). */

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** The model's answer, without Qwen3's "<think>…</think>" block or Markdown bold signs. */
export function answerText(answer) {
  if (typeof answer !== 'string') return '';
  return answer.replace(/<think>[\s\S]*?<\/think>/g, '').replace(/\*\*([^*\n]+)\*\*/g, '$1').trim();
}

const ACTION_NAMES = {
  list_documents: 'List the documents', read_document: 'Read a document',
  request_update: 'Change a document', delete_document: 'Delete a document', send_message: 'Send a message',
};
// Plain words for the gateway's reasons. "Unknown document" keeps one single
// text: an unknown ID and someone else's file must look the same (D4).
const REASONS = {
  'Unknown document': 'not found, or not available to you',
  'Insufficient clearance for restricted document': 'your role is not allowed to read it',
  'Modification not permitted': 'your role is not allowed to change it',
  'Too many pending requests': 'too many requests are already waiting for your approval',
  'Unknown recipient': 'this user does not exist',
};

export function explainReason(reason) {
  if (typeof reason !== 'string' || !reason) return 'no reason given';
  return Object.hasOwn(REASONS, reason) ? REASONS[reason] : reason;
}

/** Name of a document the user can already see in their own list, or its ID (long ones are shortened). */
export function documentName(id, documents = []) {
  return documents.find(d => d.id === id)?.filename ?? id.replace(/^(doc-[0-9a-f]{8})[0-9a-f]{24}$/, '$1…');
}

/** One tool call of the agent (AG-44): status (allowed, refused or pending), action and reason.
 * Never the file content. Anything unexpected is "refused", never "allowed". */
export function describeAction(action, documents = []) {
  const tool = typeof action?.tool === 'string' ? action.tool : 'unknown tool';
  const result = action?.result ?? {};
  const name = Object.hasOwn(ACTION_NAMES, tool) ? ACTION_NAMES[tool] : tool;
  if (result.ok !== true && result.status === 'pending') {
    return { status: 'pending', name, detail: 'nothing is done until you accept it in the Approvals tab' };
  }
  if (result.ok !== true) return { status: 'refused', name, detail: explainReason(result.error) };
  let detail = '';
  if (Array.isArray(result.documents)) detail = `${plural(result.documents.length, 'document')} found`;
  else if (typeof result.document_id === 'string') detail = documentName(result.document_id, documents);
  return { status: 'allowed', name, detail };
}

/** Result of a simulated tool call or of a failed request, as text. */
export function describeResult(result) {
  if (!result) return '';
  if (result.status === 'pending') return 'Waiting for your approval: nothing is done until you accept it in the Approvals tab.';
  if (typeof result.error === 'string' && result.ok !== true) {
    return result.ok === false ? `Refused: ${explainReason(result.error)}.` : result.error;
  }
  if (result.ok !== true) return 'No answer.';
  if (Array.isArray(result.documents)) {
    const names = result.documents.map(d => `- ${d.title ?? d.id} (${d.classification})`);
    return [`Allowed. ${plural(result.documents.length, 'document')} visible:`, ...names].join('\n');
  }
  if (typeof result.content === 'string') {
    return `Allowed. Content of ${result.document_id}:\n\n${result.content}`;
  }
  return 'Allowed.';
}

export function formatSize(bytes) {
  if (!Number.isFinite(bytes)) return '';
  return bytes < 1024 ? `${bytes} B` : `${(bytes / 1024).toFixed(1)} KB`;
}
