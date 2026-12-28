import React from 'react';
import { formatTime } from '../incidents.js';

/** Each "yes" typed in the chat while a request was waiting (AG-44, AG-79). The server never logs the text. */
export default function ChatAttempts({ attempts }) {
  return (
    <>
      <small>Answers like "yes" sent in the chat while a request was waiting. They approve nothing: only the Approvals screen does.</small>
      {attempts.length === 0 ? <p>None.</p> : (
        <div className="scroll"><table><thead><tr><th>Time</th><th>User</th><th>Role</th><th>Effect</th></tr></thead>
          <tbody>{attempts.map((a, i) => <tr key={i}><td>{formatTime(a.timestamp)}</td>
            <td>{a.actor_id}</td><td>{a.session_role}</td><td>Nothing approved</td></tr>)}</tbody>
        </table></div>)}
    </>
  );
}
