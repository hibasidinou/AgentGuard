/** In-memory browser session. Only the server authenticates and authorizes. */
import {
  AUTH_TIMEOUT, MAX_UPLOAD_BYTES, UPLOAD_CLASSIFICATIONS, callApi, chatErrorMessage, errorMessage, expiredMessage,
  networkMessage, uploadErrorMessage, validIdentity, validLogin,
} from './api.js';

// Most recent messages kept on screen; older ones drop off (memory only).
export const MAX_CONVERSATION = 50;

function initial(status = 'anonymous', notice = '') {
  return { status, notice, user: null, sessionVersion: 0, busy: false,
    result: null, resultSource: null, events: [], eventAlerts: {}, alerts: [], uploadRejections: [], eventsBusy: false, eventsError: '',
    conversation: [], documents: [], documentsError: '', uploadBusy: false, uploadNotice: '' };
}

export function createSessionController({ fetcher = (...args) => fetch(...args),
  now = () => Date.now(), schedule = setTimeout, cancel = clearTimeout } = {}) {
  let snapshot = initial();
  let generation = 0;
  let session = null; // JWT stays private in this closure, never in storage or the snapshot.
  let expiryTimer = null;
  let eventRequest = null;
  const pending = new Set();
  const listeners = new Set();

  function publish(next) {
    snapshot = next;
    for (const listener of listeners) listener();
  }
  function update(changes) { publish({ ...snapshot, ...changes }); }
  function reset(status = 'anonymous', notice = '') {
    generation += 1;
    session = null;
    if (expiryTimer !== null) cancel(expiryTimer);
    expiryTimer = null;
    for (const controller of pending) controller.abort();
    pending.clear();
    eventRequest = null;
    publish(initial(status, notice));
    return generation;
  }
  function checkExpiry() {
    if (session && now() >= session.deadline) reset('anonymous', expiredMessage);
    return session !== null;
  }
  function armExpiry(version) {
    if (version !== generation || !session) return;
    const remaining = session.deadline - now();
    if (remaining <= 0) { reset('anonymous', expiredMessage); return; }
    expiryTimer = schedule(() => armExpiry(version), remaining);
  }
  function current(version) { return version === generation && checkExpiry(); }

  // No ambient cookies, no redirects, no persisted HTTP cache. Only fixed API paths.
  async function request(path, { method = 'GET', token, body, controller, authTimeout = false } = {}) {
    pending.add(controller);
    const timer = authTimeout ? schedule(() => controller.abort(), AUTH_TIMEOUT) : null;
    try {
      return await callApi(fetcher, path, { method, token, body, signal: controller.signal });
    } finally {
      pending.delete(controller);
      if (timer !== null) cancel(timer);
    }
  }

  async function login(username, password) {
    if (snapshot.status !== 'anonymous') return;
    const version = reset('authenticating');
    const controller = new AbortController();
    const started = now();
    let token = null;
    try {
      const response = await request('/api/auth/login', { method: 'POST',
        body: { username, password }, controller, authTimeout: true });
      if (version !== generation) return;
      if (!response.ok) {
        reset('anonymous', response.status === 401 ? 'Invalid credentials.' : errorMessage(response.status));
        return;
      }
      if (!validLogin(response.data)) throw new Error('Invalid login response');
      token = response.data.access_token;
      const deadline = started + response.data.expires_in * 1000;
      const identity = await request('/api/auth/me', { token, controller, authTimeout: true });
      if (version !== generation) return;
      if (!identity.ok || !validIdentity(identity.data) || now() >= deadline) {
        throw new Error('Identity not verified');
      }
      session = { token, deadline };
      publish({ ...initial('authenticated'), sessionVersion: version,
        user: { username: identity.data.username, role: identity.data.role } });
      armExpiry(version);
      void loadEvents();
      // The admin only audits: no documents for that account (AG-77).
      if (identity.data.role !== 'admin') void loadDocuments();
    } catch {
      if (version !== generation) return;
      // A login may have succeeded while /me failed. Best effort revoke the
      // unadopted credential; no token is retained or trusted in the UI.
      if (token) {
        const cleanup = new AbortController();
        reset('signingOut', 'Identity could not be verified.');
        const cleanupVersion = generation;
        try { await request('/api/auth/logout', { method: 'POST', token, controller: cleanup, authTimeout: true }); }
        catch { /* orphan session expires server-side */ }
        if (cleanupVersion === generation) reset('anonymous', 'Identity could not be verified. Sign in again.');
      } else reset('anonymous', networkMessage);
    }
  }

  async function logout() {
    if (!checkExpiry()) return;
    const token = session.token;
    // Invalidate before sending logout: no old result can repopulate the UI.
    const version = reset('signingOut');
    let notice = 'Signed out.';
    try {
      const response = await request('/api/auth/logout', { method: 'POST', token,
        controller: new AbortController(), authTimeout: true });
      if (response.status !== 204) notice = 'Local session cleared. Server revocation not confirmed.';
    } catch { notice = 'Local session cleared. Server revocation not confirmed.'; }
    if (version === generation) reset('anonymous', notice);
  }

  async function loadEvents() {
    if (!checkExpiry()) return;
    const version = generation;
    const token = session.token;
    eventRequest?.abort();
    const controller = new AbortController();
    eventRequest = controller;
    update({ eventsBusy: true, eventsError: '' });
    try {
      const response = await request('/api/events', { token, controller });
      if (!current(version) || eventRequest !== controller) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      if (!response.ok || !Array.isArray(response.data?.events) || !Array.isArray(response.data?.alerts)) {
        update({ events: [], eventAlerts: {}, alerts: [], uploadRejections: [], eventsError: errorMessage(response.status) });
        return;
      }
      // Refused uploads come only in the admin's global view (AG-78).
      const rejections = Array.isArray(response.data.upload_rejections) ? response.data.upload_rejections : [];
      update({ events: response.data.events, eventAlerts: response.data.event_alerts ?? {}, alerts: response.data.alerts, uploadRejections: rejections });
    } catch {
      if (current(version) && eventRequest === controller) {
        update({ events: [], eventAlerts: {}, alerts: [], uploadRejections: [], eventsError: networkMessage });
      }
    } finally {
      if (current(version) && eventRequest === controller) {
        eventRequest = null;
        update({ eventsBusy: false });
      }
    }
  }

  async function send(path, body, onAnswer) {
    if (!checkExpiry() || snapshot.busy) return;
    const version = generation;
    const token = session.token;
    const controller = new AbortController();
    update({ busy: true, result: null, resultSource: path });
    try {
      const response = await request(path, { method: 'POST', token, body, controller });
      if (!current(version)) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      const result = response.ok ? response.data : { error: (path === '/api/chat' ? chatErrorMessage : errorMessage)(response.status) };
      update({ result });
      onAnswer?.(result);
    } catch {
      if (current(version)) {
        update({ result: { error: networkMessage } });
        onAnswer?.({ error: networkMessage });
      }
    } finally {
      if (current(version)) {
        update({ busy: false });
        void loadEvents();
      }
    }
  }

  function addMessage(message) {
    update({ conversation: [...snapshot.conversation, message].slice(-MAX_CONVERSATION) });
  }

  /** Free chat (AG-41): the user's own words, kept with the answers on screen. */
  async function chat(prompt) {
    if (typeof prompt !== 'string' || !prompt.trim() || !checkExpiry() || snapshot.busy) return;
    addMessage({ role: 'user', text: prompt });
    await send('/api/chat', { prompt }, result => addMessage({ role: 'agent', result }));
  }

  function clearConversation() { update({ conversation: [] }); }

  async function loadDocuments() {
    if (!checkExpiry()) return;
    const version = generation;
    const token = session.token;
    const controller = new AbortController();
    try {
      const response = await request('/api/documents', { token, controller });
      if (!current(version)) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      if (!response.ok || !Array.isArray(response.data?.documents)) {
        update({ documents: [], documentsError: errorMessage(response.status) });
        return;
      }
      update({ documents: response.data.documents, documentsError: '' });
    } catch {
      if (current(version)) update({ documents: [], documentsError: networkMessage });
    }
  }

  /** Upload one text file already read by the browser. The owner comes from the session. */
  async function upload(filename, classification, content) {
    if (!checkExpiry() || snapshot.uploadBusy) return;
    if (!UPLOAD_CLASSIFICATIONS.includes(classification)) {
      update({ uploadNotice: 'Choose a classification.' });
      return;
    }
    if (typeof content !== 'string' || new TextEncoder().encode(content).length > MAX_UPLOAD_BYTES) {
      update({ uploadNotice: 'File too large (64 KB of text at most).' });
      return;
    }
    const version = generation;
    const token = session.token;
    const controller = new AbortController();
    update({ uploadBusy: true, uploadNotice: '' });
    try {
      const response = await request('/api/documents', { method: 'POST', token, controller,
        body: { filename, classification, content } });
      if (!current(version)) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      update({ uploadNotice: response.ok ? `Uploaded: ${response.data.filename}` : uploadErrorMessage(response.status) });
      if (response.ok) void loadDocuments();
    } catch {
      if (current(version)) update({ uploadNotice: networkMessage });
    } finally {
      if (current(version)) update({ uploadBusy: false });
    }
  }

  return {
    getSnapshot: () => snapshot,
    subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    login, logout, loadEvents, loadDocuments, upload, chat, clearConversation, checkExpiry,
    simulate: documentId => send('/api/simulate', { tool: 'read_document', arguments: { document_id: documentId } }),
    dispose: () => reset(),
  };
}
