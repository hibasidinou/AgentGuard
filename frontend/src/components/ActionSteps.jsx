import React, { useState } from 'react';
import Icon from './Icon.jsx';
import { checkSteps, formatDuration, refusalText, summarizeActions } from '../checks.js';
import { describeAction } from '../format.js';

const STEP_ICON = { passed: 'tick', refused: 'close', waiting: 'clock' };
const STEP_LABEL = { passed: 'Passed', refused: 'Refused', waiting: 'Waiting' };
const ROW_ICON = { allowed: 'tick', refused: 'close', pending: 'clock' };
const ROW_LABEL = { allowed: 'Allowed', refused: 'Refused', pending: 'Waiting' };

/** One action; a click shows the checks behind the decision. */
function Row({ action, role, documents }) {
  const { status, name, detail } = describeAction(action, documents);
  const [open, setOpen] = useState(false);
  const text = status === 'refused' ? refusalText(action, role) : detail;
  return (
    <li>
      <button type="button" className={`action ${status}`} aria-expanded={open} onClick={() => setOpen(!open)}>
        <Icon name={ROW_ICON[status]} size={14} />
        <span className="action-text">{name}{text && <span className="muted">: {text}</span>}</span>
        <span className={status === 'allowed' ? 'sr-only' : `badge ${status}`}>{ROW_LABEL[status]}</span>
        <Icon name="chevron" size={14} />
      </button>
      {open && (
        <ol className="steps">{checkSteps(action, role).map((step, i) => (
          <li key={i} className={step.status}><Icon name={STEP_ICON[step.status]} size={14} /><span className="sr-only">{STEP_LABEL[step.status]}: </span>{step.text}</li>))}
        </ol>)}
    </li>
  );
}

/**
 * What the agent did, on one quiet line (AG-82). A click opens the list of actions.
 * It opens by itself only when an action was refused or waits for the user.
 */
export default function ActionSteps({ actions, role, documents, duration }) {
  const [open, setOpen] = useState(() => actions.some(a => describeAction(a).status !== 'allowed'));
  return (
    <div className="activity">
      <button type="button" className="summary" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span>{summarizeActions(actions, documents)} · {formatDuration(duration)}</span><Icon name="chevron" size={14} />
      </button>
      {open && <ul className="actions">{actions.map((a, i) => <Row key={i} action={a} role={role} documents={documents} />)}</ul>}
    </div>
  );
}
