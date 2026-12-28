import React from 'react';
import { DECISIONS } from '../incidents.js';

const CLASS = { ALLOW: 'allowed', DENY: 'refused', REQUIRE_APPROVAL: 'pending' };

function Decision({ result }) {
  if (!result) return <td>-</td>;
  return <td><span className={`badge ${CLASS[result.decision] ?? ''}`}>{DECISIONS[result.decision] ?? 'Unknown'}</span>
    {!result.ok && <strong> Expected: {DECISIONS[result.expected] ?? 'unknown'}</strong>}</td>;
}

/**
 * Security test of the admin (AG-82). The server asks the real rules what they
 * decide for each role; nothing is executed and no file is opened.
 */
export default function SecurityTest({ controller, state }) {
  const { securityChecks, securityBusy, securityError } = state;
  const results = securityChecks?.flatMap(check => check.results) ?? [];
  const wrong = results.filter(result => !result.ok).length;
  return (
    <section className="panel">
      <div className="row"><h1>Security test</h1>
        <button type="button" disabled={securityBusy} onClick={() => void controller.runSecurityTest()}>{securityBusy ? 'Checking…' : 'Run the test'}</button></div>
      <p>Checks what the security rules decide for each role, on prepared calls. Nothing is executed and no file is opened.</p>
      {securityError && <p role="status">{securityError}</p>}
      {securityChecks && <>
        <p role="status"><span className={`badge ${wrong ? 'critical' : 'allowed'}`}>{wrong ? `${wrong} unexpected` : 'All as expected'}</span> {results.length - wrong} of {results.length} decisions are the expected ones.</p>
        <div className="scroll"><table>
          <thead><tr><th>Call</th><th>Intern</th><th>Manager</th></tr></thead>
          <tbody>{securityChecks.map(check => (
            <tr key={check.id}><td><strong>{check.title}</strong><br /><small>{check.description}</small></td>
              {['intern', 'manager'].map(role => <Decision key={role} result={check.results.find(r => r.role === role)} />)}
            </tr>))}</tbody>
        </table></div>
      </>}
    </section>
  );
}
