import React, { useEffect, useRef, useState } from 'react';
import Icon from './Icon.jsx';
import Thinking from './Thinking.jsx';
import Message, { spokenText } from './Message.jsx';
import { prefersReducedMotion } from '../motion.js';

const EXAMPLES = ['Which documents can I see?', 'Summarize the project roadmap.', 'Read the document private-budget.'];

/**
 * Main screen of a user (AG-41, AG-82): only a chat. Questions and answers stay
 * in browser memory and are erased on logout. Every tool call of the agent is
 * listed with the gateway's decision.
 * The model sees one question at a time: earlier messages are not sent back.
 */
export default function ChatPanel({ controller, state, onView }) {
  const [prompt, setPrompt] = useState('');
  const box = useRef(null); // the part that scrolls
  const list = useRef(null);
  const follow = useRef(true); // false while the user reads something higher up
  const lastTop = useRef(0);
  const seen = useRef(new WeakSet()); // messages already shown once: never animated again
  const keys = useRef(new WeakMap());
  const input = useRef(null);
  const { user, conversation, conversationId, answeringId, askedAt, busy, approvals } = state;
  const thinking = answeringId !== null && answeringId === conversationId;
  const started = conversation.length > 0;

  function messageKey(message) {
    if (!keys.current.has(message)) keys.current.set(message, crypto.randomUUID());
    return keys.current.get(message);
  }
  function onScroll({ currentTarget: { scrollTop, scrollHeight, clientHeight } }) {
    if (scrollTop < lastTop.current - 1) follow.current = false;
    if (scrollHeight - scrollTop - clientHeight < 40) follow.current = true;
    lastTop.current = scrollTop;
  }
  useEffect(() => { conversation.forEach(m => seen.current.add(m)); }, [conversation]);
  // Another conversation opens at its end at once; a new question always scrolls down.
  useEffect(() => { follow.current = true; lastTop.current = 0; box.current?.scrollTo({ top: box.current.scrollHeight }); }, [conversationId]);
  useEffect(() => { if (conversation.at(-1)?.role === 'user') follow.current = true; }, [conversation]);
  // Follows the text smoothly while it grows.
  useEffect(() => {
    if (!started) return undefined;
    const observer = new ResizeObserver(() => {
      if (follow.current) box.current?.scrollTo({ top: box.current.scrollHeight, behavior: prefersReducedMotion() ? 'auto' : 'smooth' });
    });
    observer.observe(list.current);
    return () => observer.disconnect();
  }, [started]);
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
        <button type="button" className="round" aria-label="Add a file" title="Add a file" onClick={() => onView('documents')}><Icon name="plus" /></button>
        <textarea id="prompt" ref={input} aria-label="Your question" value={prompt} onChange={e => setPrompt(e.target.value)} rows={1} maxLength={3000}
          placeholder="Ask about your documents…"
          onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) submit(e); }} />
        <button type="submit" className="round send" aria-label="Send" title="Send" disabled={busy || !prompt.trim()}><Icon name="send" /></button>
      </form>
      <small>AgentGuard checks every action of the AI. University prototype: do not use real confidential data.</small>
    </div>
  );

  if (conversation.length === 0) {
    return (
      <div className="chat-screen empty">
        <span className="hero"><Icon name="shield" size={34} /></span>
        <h1>What can I do for you, {user.username}?</h1>
        {composer}
        <div className="examples">{EXAMPLES.map(text => <button key={text} type="button" className="secondary" onClick={() => { setPrompt(text); input.current?.focus(); }}>{text}</button>)}</div>
      </div>
    );
  }
  return (
    <div className="chat-screen">
      <div className="chat" ref={box} onScroll={onScroll}>
        <div className="messages" ref={list}>
          {conversation.map(m => <Message key={messageKey(m)} message={m} documents={state.documents} role={user.role} fresh={!seen.current.has(m)} />)}
          {thinking && <Thinking since={askedAt} />}
        </div>
      </div>
      <p className="sr-only" role="status">{thinking ? 'The agent is thinking' : spokenText(conversation.at(-1))}</p>
      {composer}
    </div>
  );
}
