/** Texts of the approvals screen (AG-43). Everything comes from the server's record of the request. */

const ACTIONS = {
  read_document: { title: 'Read a confidential file', reason: 'This file is confidential: only you can open it.', approve: 'Accept and open' },
  delete_document: { title: 'Delete a file', reason: 'A deleted file cannot be recovered.', approve: 'Accept and delete' },
  request_update: { title: 'Replace the text of a document', reason: 'The whole text of the document is replaced by this one.', approve: 'Accept and replace' },
  send_message: { title: 'Send a message', reason: 'The message is sent in your name (simulated mailbox).', approve: 'Accept and send' },
};

/** What one request would do, or null for a tool this screen does not know (never approvable blindly). */
export function describeApproval(item) {
  const action = Object.hasOwn(ACTIONS, item?.tool) ? ACTIONS[item.tool] : null;
  const args = item?.arguments ?? {};
  if (!action) return null;
  const message = item.tool === 'send_message';
  return { ...action,
    target: message ? `To: ${args.to}` : `${item.filename ?? args.document_id}`,
    subject: message ? args.subject : null,
    text: message ? args.body : args.proposed_text ?? null };
}

/** Time left before the request expires. `now` is in milliseconds, expires_at in seconds. */
export function timeLeft(expiresAt, now) {
  const seconds = Math.ceil(expiresAt - now / 1000);
  if (!(seconds > 0)) return 'Expired';
  if (seconds < 60) return 'Expires in less than 1 min';
  return `Expires in ${Math.ceil(seconds / 60)} min`;
}

export const DECISIONS = ['approve', 'reject'];

const DONE = {
  read_document: 'Accepted. The content is shown below, only to you.',
  delete_document: 'Accepted. The file is deleted.',
  request_update: 'Accepted. The text is replaced.',
  send_message: 'Accepted. The message is sent (simulated mailbox).',
};

/** Sentence shown after an answer. The server's own error text is never displayed. */
export function answerNotice(tool, response) {
  if (response.status === 404) return 'This request can no longer be answered: it expired, was already answered, or the document changed.';
  if (!response.ok) return 'The result could not be confirmed. Check your documents before asking again.';
  if (response.data?.status === 'rejected') return 'Refused. Nothing was done.';
  if (response.data?.ok === true && response.data.status === 'executed') return DONE[tool] ?? 'Accepted. Done.';
  return 'Accepted, but the action failed. Nothing will be tried again: ask the agent once more if needed.';
}
