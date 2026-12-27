import React, { useEffect, useLayoutEffect, useState } from 'react';
import { describeApproval, timeLeft } from '../approvals.js';

// After an answer the next request moves up under the mouse: a double click must not answer it too.
const SETTLE_MS = 800;

/**
 * Requests waiting for this user's answer (AG-43). It shows what the server
 * recorded, never the model's words, and sends back only the ID and the answer.
 * The server checks again who answers: hiding a button here protects nothing.
 */
export default function Approvals({ controller, state }) {
  const { approvals, approvalsError, approvalBusy, approvalNotice, approvalContent } = state;
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 5000);
    return () => clearInterval(timer);
  }, [approvals]);
  const [settling, setSettling] = useState(false);
  useLayoutEffect(() => {
    if (!approvalNotice) return undefined;
    setSettling(true);
    const timer = setTimeout(() => setSettling(false), SETTLE_MS);
    return () => clearTimeout(timer);
  }, [approvalNotice]);

  return (
    <section className="panel" aria-labelledby="approvals-title">
      <div className="row"><h2 id="approvals-title">Waiting for your approval ({approvals.length})</h2>
        <button className="secondary" onClick={() => void controller.loadApprovals()}>Refresh</button></div>
      <small>The agent cannot do these actions alone. Typing "yes" in the chat does not approve anything.</small>
      {approvalNotice && <p role="status">{approvalNotice}</p>}
      {approvalContent !== null && <>
        <pre>{approvalContent}</pre>
        <button className="secondary" onClick={() => controller.hideApprovalContent()}>Hide the content</button>
      </>}
      {approvalsError && <p role="status">{approvalsError}</p>}
      {!approvalsError && approvals.length === 0 && <p>No request is waiting.</p>}
      {approvals.map(item => {
        const view = describeApproval(item);
        const left = timeLeft(item.expires_at, now);
        const locked = approvalBusy || settling || left === 'Expired';
        return (
          <article className="approval" key={item.action_id}>
            <div className="row"><h3>{view?.title ?? 'Unknown action'}</h3><span className="badge">{left}</span></div>
            {view && <p><strong>{view.target}</strong></p>}
            {view?.subject != null && <p>Subject: {view.subject}</p>}
            {view?.text != null && <pre>{view.text}</pre>}
            <p>{view?.reason ?? 'This screen does not know this action. You can only refuse it.'}</p>
            <small>Asked in the session of {item.requester_id}, {new Date(item.created_at * 1000).toLocaleTimeString()}</small>
            <div className="choices">
              {view && <button disabled={locked} onClick={() => void controller.answerApproval(item.action_id, 'approve')}>{view.approve}</button>}
              <button className="secondary" disabled={locked} onClick={() => void controller.answerApproval(item.action_id, 'reject')}>Refuse</button>
            </div>
          </article>
        );
      })}
    </section>
  );
}
