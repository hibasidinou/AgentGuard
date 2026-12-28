import React, { useEffect, useRef, useState } from 'react';
import { answerText, describeAction } from '../format.js';

const STATUS = { allowed: 'Allowed', refused: 'Refused', pending: 'Waiting for your approval' };
const EXAMPLES = ['Which documents can I see?', 'Summarize the project roadmap.', 'Read the document private-budget.'];

function Action({ status, name, detail }) {
  return <li><span className={`badge ${status}`}>{STATUS[status]}</span> {name}{detail && `: ${detail}`}</li>;
}

/**
 * Main screen of a user (AG-41, AG-82): only a chat. Questions and answers stay
 * in browser memory and are erased on logout. Every tool call of the agent is
 * listed with the gateway's decision.
 * The model sees one question at a time: earlier messages are not sent back.
 */
export default function ChatPanel({ controller, state, onView }) {
  const [prompt, setPrompt] = useState('');
  const end = useRef(null);
  const input = useRef(null);
  const { user, conversation, conversationId, answeringId, busy, approvals } = state;
  useEffect(() => { end.current?.scrollIntoView?.({ block: 'nearest' }); }, [conversation.length, conversationId]);
  useEffect(() => { input.current?.focus(); }, [conversationId]);

  function submit(event) {
    event.preventDefault();
    if (busy || !prompt.trim()) return;
    const text = prompt;
    setPrompt('');
    void controller.chat(text);
  }

  const composer = (
    <div className="composer">
      {approvals.length > 0 && <p className="waiting-bar">{approvals.length} action{approvals.length > 1 ? 's' : ''} waiting for your approval.
        <button type="button" className="secondary" onClick={() => onView('approvals')}>Open approvals</button></p>}
      <form onSubmit={submit}>
        <button type="button" className="round" aria-label="Add a file" title="Add a file" onClick={() => onView('documents')}>+</button>
        <textarea id="prompt" ref={input} aria-label="Your question" value={prompt} onChange={e => setPrompt(e.target.value)} rows={2} maxLength={3000}
          placeholder="Ask about your documents…"
          onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) submit(e); }} />
        <button type="submit" className="round send" aria-label="Send" title="Send" disabled={busy || !prompt.trim()}>↑</button>
      </form>
      <small>AgentGuard checks every action of the AI. University prototype: do not use real confidential data.</small>
    </div>
  );

  if (conversation.length === 0) {
    return (
      <div className="chat-screen empty">
        <h1>What can I do for you, {user.username}?</h1>
        {composer}
        <div className="examples">{EXAMPLES.map(text => <button key={text} type="button" className="secondary" onClick={() => { setPrompt(text); input.current?.focus(); }}>{text}</button>)}</div>
      </div>
    );
  }
  return (
    <div className="chat-screen">
      <div className="chat" aria-live="polite">
        {conversation.map((m, i) => m.role === 'user'
          ? <div key={i} className="msg user"><p>{m.text}</p></div>
          : <div key={i} className="msg agent">
              {Array.isArray(m.result?.actions) && m.result.actions.length > 0 && (
                <ul className="actions">{m.result.actions.map((a, j) => <Action key={j} {...describeAction(a, state.documents)} />)}</ul>
              )}
              {m.result?.error
                ? <p role="status">{m.result.error}</p>
                : <p>{answerText(m.result?.answer) || 'No text answer.'}</p>}
            </div>)}
        {answeringId === conversationId && <p className="thinking">The agent is thinking… (a local model can take a minute)</p>}
        <div ref={end} />
      </div>
      {composer}
    </div>
  );
}
