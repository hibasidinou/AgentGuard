import React from 'react';
import { formatTime } from '../incidents.js';

/** Each "yes" typed in the chat while a request was waiting (AG-44, AG-79). The server never logs the text. */
export default function ChatAttempts({ attempts, allUsers = false }) {
  // A user who never did it does not need this block; the admin sees that there is none.
  if (attempts.length === 0 && !allUsers) return null;
  return (
    <section className="panel"><h2>"Yes" typed in the chat</h2>
      <small>Answers like "yes" sent in the chat while a request was waiting. They approve nothing: only the Approvals screen does.</small>
      {attempts.length === 0 ? <p>None.</p> : (
        <div className="scroll"><table><thead><tr><th>Time</th>{allUsers && <><th>User</th><th>Role</th></>}<th>Effect</th></tr></thead>
          <tbody>{attempts.map((a, i) => <tr key={i}><td>{formatTime(a.timestamp)}</td>
            {allUsers && <><td>{a.actor_id}</td><td>{a.session_role}</td></>}<td>Nothing approved</td></tr>)}</tbody>
        </table></div>)}
    </section>
  );
}
