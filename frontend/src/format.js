/** Turn backend results into plain sentences for the dashboard (AG-41: no raw JSON). */

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** The model's answer, without Qwen3's "<think>…</think>" reasoning block. */
export function answerText(answer) {
  if (typeof answer !== 'string') return '';
  return answer.replace(/<think>[\s\S]*?<\/think>/g, '').trim();
}

/** One tool call of the agent, in one short line. Never shows the file content. */
export function describeAction(action) {
  const tool = typeof action?.tool === 'string' ? action.tool : 'unknown tool';
  const result = action?.result ?? {};
  const target = typeof result.document_id === 'string' ? ` ${result.document_id}` : '';
  if (result.ok === true) {
    if (Array.isArray(result.documents)) return `${tool}: allowed (${plural(result.documents.length, 'document')} listed)`;
    return `${tool}${target}: allowed`;
  }
  if (result.status === 'pending') return `${tool}: waiting for your approval (see below)`;
  return `${tool}: refused (${typeof result.error === 'string' ? result.error : 'no reason given'})`;
}

/** Result of a simulated tool call or of a failed request, as text. */
export function describeResult(result) {
  if (!result) return '';
  if (result.status === 'pending') return 'Waiting for your approval: nothing is done until you accept.';
  if (typeof result.error === 'string' && result.ok !== true) {
    return result.ok === false ? `Refused: ${result.error}` : result.error;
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
