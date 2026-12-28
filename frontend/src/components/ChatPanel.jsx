import React, { useEffect, useRef, useState } from 'react';
import { answerText, describeAction } from '../format.js';

const STATUS = { allowed: 'Allowed', refused: 'Refused', pending: 'Waiting for your approval' };

function Action({ status, name, detail }) {
  return <li><span className={`badge ${status}`}>{STATUS[status]}</span> {name}{detail && `: ${detail}`}</li>;
}

/**
 * Free chat with the agent (AG-41). The user writes their own question; each
 * question and answer stays on screen (browser memory only, cleared on logout).
 * Every tool call the agent made is listed with the gateway's decision.
 * The model sees one question at a time: earlier messages are not sent back.
 */
export default function ChatPanel({ controller, state }) {
  const [prompt, setPrompt] = useState('');
  const end = useRef(null);
  const { conversation, busy } = state;
  useEffect(() => { end.current?.scrollIntoView?.({ block: 'nearest' }); }, [conversation.length]);

  function submit(event) {
    event.preventDefault();
    if (busy || !prompt.trim()) return;
    const text = prompt;
    setPrompt('');
    void controller.chat(text);
  }

  return (
    <section className="panel">
      <div className="row"><h2>Chat with the agent</h2>
        <button className="secondary" disabled={busy || conversation.length === 0} onClick={() => controller.clearConversation()}>Clear</button>
      </div>
      <div className="chat" aria-live="polite">
        {conversation.length === 0 && <p>Ask a question about your documents, for example: "Summarize my file notes.txt".</p>}
        {conversation.map((m, i) => m.role === 'user'
          ? <div key={i} className="msg user"><strong>You</strong><p>{m.text}</p></div>
          : <div key={i} className="msg agent"><strong>Agent</strong>
              {m.result?.error
                ? <p role="status">{m.result.error}</p>
                : <p>{answerText(m.result?.answer) || 'No text answer.'}</p>}
              {Array.isArray(m.result?.actions) && m.result.actions.length > 0 && (
                <ul className="actions">{m.result.actions.map((a, j) => <Action key={j} {...describeAction(a, state.documents)} />)}</ul>
              )}
            </div>)}
        {busy && <p>The agent is thinking… (a local model can take a minute)</p>}
        <div ref={end} />
      </div>
      <form className="wide" onSubmit={submit}>
        <label htmlFor="prompt">Your question</label>
        <textarea id="prompt" value={prompt} onChange={e => setPrompt(e.target.value)} rows={3} maxLength={3000}
          placeholder="Write your own question…"
          onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) submit(e); }} />
        <button type="submit" disabled={busy || !prompt.trim()}>Send</button>
        <small> Enter sends, Shift+Enter adds a line. Needs Ollama with qwen3:1.7b.</small>
      </form>
    </section>
  );
}
