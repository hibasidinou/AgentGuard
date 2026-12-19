import React, { useState } from 'react';
import { UPLOAD_CLASSIFICATIONS } from '../api.js';
import { formatSize } from '../format.js';

/**
 * Upload a text file and list the documents this user may see (AG-41).
 * The browser only reads the file as text; the server checks the name,
 * the content, the size and the quota, and decides the owner.
 */
export default function DocumentsPanel({ controller, state }) {
  const [classification, setClassification] = useState('private');
  const [file, setFile] = useState(null);
  const { documents, documentsError, uploadBusy, uploadNotice } = state;

  async function submit(event) {
    event.preventDefault();
    if (!file || uploadBusy) return;
    const form = event.currentTarget;
    let content;
    try { content = await file.text(); } catch { content = null; }
    if (content === null) return;
    await controller.upload(file.name, classification, content);
    form.reset();
    setFile(null);
  }

  return (
    <section className="panel">
      <div className="row"><h2>Documents</h2><button className="secondary" onClick={() => void controller.loadDocuments()}>Refresh</button></div>
      <form onSubmit={submit}>
        <label htmlFor="upload-file">Text file (64 KB at most)</label>
        <input id="upload-file" type="file" accept=".txt,.md,.csv,.json,text/plain" onChange={e => setFile(e.target.files?.[0] ?? null)} />
        <label htmlFor="upload-classification">Who can see it</label>
        <select id="upload-classification" value={classification} onChange={e => setClassification(e.target.value)}>
          {UPLOAD_CLASSIFICATIONS.map(c => <option key={c} value={c}>{c}</option>)}
        </select>
        <button type="submit" disabled={!file || uploadBusy}>{uploadBusy ? 'Uploading…' : 'Upload'}</button>
      </form>
      {uploadNotice && <p role="status">{uploadNotice}</p>}
      {documentsError ? <p role="status">{documentsError}</p> : (
        <div className="scroll"><table><thead><tr><th>Name</th><th>Classification</th><th>Size</th><th>Owner</th></tr></thead>
          <tbody>{documents.map(d => <tr key={d.id}><td>{d.filename}</td><td>{d.classification}</td><td>{formatSize(d.size)}</td><td>{d.mine ? 'You' : 'Shared'}</td></tr>)}</tbody>
        </table></div>
      )}
      {!documentsError && documents.length === 0 && <p>No documents yet.</p>}
    </section>
  );
}
