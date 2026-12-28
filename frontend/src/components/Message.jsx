import React, { useEffect, useRef, useState } from 'react';
import Icon from './Icon.jsx';
import ActionSteps from './ActionSteps.jsx';
import { formatDuration } from '../checks.js';
import { answerText } from '../format.js';
import { prefersReducedMotion, splitWords, visibleWords } from '../motion.js';

/** The answer appears word by word, with a discreet cursor. An old answer is shown at once. */
function Answer({ text, animate, onDone }) {
  const words = splitWords(text);
  const [shown, setShown] = useState(animate ? 1 : words.length);
  const writing = shown < words.length;
  useEffect(() => {
    if (!animate) return undefined;
    const start = performance.now();
    let frame = requestAnimationFrame(function next(now) {
      const count = visibleWords(now - start, words.length);
      setShown(count);
      if (count < words.length) frame = requestAnimationFrame(next); else onDone();
    });
    return () => cancelAnimationFrame(frame);
  }, []); // once, when the answer arrives
  if (!writing) return <p>{text}</p>;
  return <p>{words.slice(0, shown).map((word, i) => <span key={i} className="word">{word}</span>)}<span className="cursor" aria-hidden="true" /></p>;
}

function CopyButton({ text }) {
  const [label, setLabel] = useState('Copy');
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  async function copy() {
    let result = 'Copied';
    try { await navigator.clipboard.writeText(text); } catch { result = 'Copy failed'; }
    setLabel(result);
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setLabel('Copy'), 1500);
  }
  return <button type="button" className="copy" onClick={() => void copy()}><Icon key={label} name={label === 'Copied' ? 'check' : 'copy'} size={14} />{label}</button>;
}

/** One message (AG-41). `fresh` is true only the first time it is shown, so old messages never move again. */
export default function Message({ message, documents, role, fresh }) {
  const [animate] = useState(() => fresh && !prefersReducedMotion());
  const [entering, setEntering] = useState(animate);
  const [done, setDone] = useState(!animate);
  const enter = entering ? ' enter' : '';
  const end = event => { if (event.target === event.currentTarget) setEntering(false); };
  if (message.role === 'user') return <div className={`msg user${enter}`} onAnimationEnd={end}><p>{message.text}</p></div>;
  const { actions, error, answer } = message.result ?? {};
  const text = answerText(answer);
  const calls = Array.isArray(actions) ? actions : [];
  const duration = message.duration ?? 0;
  return (
    <div className={`msg agent${enter}`} onAnimationEnd={end}>
      {calls.length > 0 ? <ActionSteps actions={calls} role={role} documents={documents} duration={duration} />
        : !error && <p className="took">Answered in {formatDuration(duration)}</p>}
      {error ? <p>{error}</p> : text ? <>
        <Answer text={text} animate={animate} onDone={() => setDone(true)} />
        <div className="msg-tools">{done && <CopyButton text={text} />}</div>
      </> : <p>No text answer.</p>}
    </div>
  );
}

/** Said once by a screen reader, instead of every word while it appears. */
export function spokenText(message) {
  if (message?.role !== 'agent') return '';
  return message.result?.error || answerText(message.result?.answer) || 'No text answer.';
}
