import React, { useEffect, useState } from 'react';
import { formatDuration } from '../checks.js';

/** While the model works: dots and the time since the question (AG-82). */
export default function Thinking({ since }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(timer);
  }, []);
  const elapsed = now - (since ?? now);
  return <p className="thinking"><span className="dots" aria-hidden="true"><i /><i /><i /></span>
    <span>Thinking… <span className="timer">{formatDuration(elapsed)}</span>{elapsed > 15000 && <small> A local model can take a minute.</small>}</span></p>;
}
