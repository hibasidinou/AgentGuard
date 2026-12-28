/** In-memory browser session. Only the server authenticates and authorizes. */
import {
  AUTH_TIMEOUT, MAX_UPLOAD_BYTES, UPLOAD_CLASSIFICATIONS, callApi, chatErrorMessage, errorMessage, expiredMessage,
  networkMessage, uploadErrorMessage, validIdentity, validLogin,
} from './api.js';
import { DECISIONS, answerNotice } from './approvals.js';

// Most recent messages kept in one conversation; older ones drop off (memory only).
export const MAX_CONVERSATION = 50;
// Conversations listed in the side panel, newest first (AG-82). Lost on logout, like the messages.
export const MAX_CONVERSATIONS = 30;
const TITLE_LENGTH = 40;
// After an answer the next request moves up under the mouse: a double click must not answer it too.
export const APPROVAL_LOCK_MS = 800;

const NO_ACTIVITY = { events: [], eventAlerts: {}, alerts: [], approvalOutcomes: {}, chatAttempts: [], uploadRejections: [] };

function initial(status = 'anonymous', notice = '') {
  return { status, notice, user: null, sessionVersion: 0, busy: false,
    result: null, resultSource: null, ...NO_ACTIVITY, eventsBusy: false, eventsError: '',
    conversations: [], conversationId: null, conversation: [], answeringId: null, askedAt: null,
    sessionStartedAt: null, sessionEndsAt: null,
    securityChecks: null, securityBusy: false, securityError: '', documents: [], documentsError: '', uploadBusy: false, uploadNotice: '',
    approvals: [], approvalsError: '', approvalBusy: false, approvalLocked: false, approvalNotice: '', approvalContent: null };
}

/** Name of a conversation in the side panel: the start of its first question. */
export function conversationTitle(prompt) {
  const text = prompt.trim().replace(/\s+/g, ' ');
  return text.length > TITLE_LENGTH ? `${text.slice(0, TITLE_LENGTH).trimEnd()}…` : text;
}

export function createSessionController({ fetcher = (...args) => fetch(...args),
  now = () => Date.now(), schedule = setTimeout, cancel = clearTimeout } = {}) {
  let snapshot = initial();
  let generation = 0;
  let session = null; // JWT stays private in this closure, never in storage or the snapshot.
  let expiryTimer = null;
  let eventRequest = null;
  let approvalRequest = null;
  let approvalLockTimer = null;
  let lastConversation = 0;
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
    if (approvalLockTimer !== null) cancel(approvalLockTimer);
    approvalLockTimer = null;
    for (const controller of pending) controller.abort();
    pending.clear();
    eventRequest = null;
    approvalRequest = null;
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
      publish({ ...initial('authenticated'), sessionVersion: version, sessionStartedAt: started, sessionEndsAt: deadline,
        user: { username: identity.data.username, role: identity.data.role } });
      armExpiry(version);
      void loadEvents();
      // The admin only audits: no documents for that account (AG-77).
      if (identity.data.role !== 'admin') { void loadDocuments(); void loadApprovals(); }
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
        update({ ...NO_ACTIVITY, eventsError: errorMessage(response.status) });
        return;
      }
      // Refused uploads come only in the admin's global view (AG-78).
      const rejections = Array.isArray(response.data.upload_rejections) ? response.data.upload_rejections : [];
      update({ events: response.data.events, eventAlerts: response.data.event_alerts ?? {}, alerts: response.data.alerts, uploadRejections: rejections,
        approvalOutcomes: response.data.approval_outcomes ?? {}, chatAttempts: response.data.chat_approval_attempts ?? [] });
    } catch {
      if (current(version) && eventRequest === controller) {
        update({ ...NO_ACTIVITY, eventsError: networkMessage });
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
        void loadApprovals();   // the call may have created a request (AG-43)
      }
    }
  }

  /** `conversation` is always the messages of the open conversation, empty for a new one. */
  function showConversation(conversations, conversationId, changes = {}) {
    update({ ...changes, conversations, conversationId,
      conversation: conversations.find(c => c.id === conversationId)?.messages ?? [] });
  }

  /** The answer goes to the conversation of its question, even if another one is open now. */
  function addMessage(id, message, changes) {
    showConversation(snapshot.conversations.map(c => c.id === id
      ? { ...c, messages: [...c.messages, message].slice(-MAX_CONVERSATION) } : c), snapshot.conversationId, changes);
  }

  /** Free chat (AG-41): the user's own words, kept with the answers on screen. */
  async function chat(prompt) {
    if (typeof prompt !== 'string' || !prompt.trim() || !checkExpiry() || snapshot.busy) return;
    let id = snapshot.conversationId;
    if (id === null) {
      id = ++lastConversation;
      showConversation([{ id, title: conversationTitle(prompt), messages: [] }, ...snapshot.conversations].slice(0, MAX_CONVERSATIONS), id);
    }
    const askedAt = now();
    addMessage(id, { role: 'user', text: prompt }, { answeringId: id, askedAt });
    await send('/api/chat', { prompt }, result => addMessage(id, { role: 'agent', result, duration: now() - askedAt }, { answeringId: null, askedAt: null }));
  }

  function newConversation() { showConversation(snapshot.conversations, null); }
  function clearConversations() { showConversation([], null); }
  function openConversation(id) {
    if (snapshot.conversations.some(c => c.id === id)) showConversation(snapshot.conversations, id);
  }
  function deleteConversation(id) {
    showConversation(snapshot.conversations.filter(c => c.id !== id), snapshot.conversationId === id ? null : snapshot.conversationId);
  }

  /** Admin only (AG-82): what the rules decide for each role. The server runs nothing. */
  async function runSecurityTest() {
    if (!checkExpiry() || snapshot.securityBusy) return;
    const version = generation;
    const token = session.token;
    update({ securityBusy: true, securityError: '', securityChecks: null });
    try {
      const response = await request('/api/security-test', { token, controller: new AbortController() });
      if (!current(version)) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      if (response.ok && Array.isArray(response.data?.checks)) update({ securityChecks: response.data.checks });
      else update({ securityError: errorMessage(response.status) });
    } catch {
      if (current(version)) update({ securityError: networkMessage });
    } finally {
      if (current(version)) update({ securityBusy: false });
    }
  }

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

  /** Requests waiting for this user's answer (AG-43). Only the newest refresh counts. */
  async function loadApprovals() {
    if (!checkExpiry()) return;
    const version = generation;
    const token = session.token;
    approvalRequest?.abort();
    const controller = new AbortController();
    approvalRequest = controller;
    try {
      const response = await request('/api/approvals', { token, controller });
      if (!current(version) || approvalRequest !== controller) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      if (!response.ok || !Array.isArray(response.data?.approvals)) {
        update({ approvals: [], approvalsError: errorMessage(response.status) });
        return;
      }
      update({ approvals: response.data.approvals, approvalsError: '' });
    } catch {
      if (current(version) && approvalRequest === controller) update({ approvals: [], approvalsError: networkMessage });
    }
  }

  /** Block the buttons for a moment. Only this timer unlocks them, whatever is hidden or refreshed meanwhile. */
  function lockApprovals(version) {
    update({ approvalLocked: true });
    approvalLockTimer = schedule(() => {
      if (version !== generation) return;
      approvalLockTimer = null;
      update({ approvalLocked: false });
    }, APPROVAL_LOCK_MS);
  }

  /** Accept or refuse one listed request. Only its ID is sent; never retried automatically. */
  async function answerApproval(actionId, decision) {
    if (!checkExpiry() || snapshot.approvalBusy || snapshot.approvalLocked || !DECISIONS.includes(decision)) return;
    const item = snapshot.approvals.find(a => a.action_id === actionId);
    if (!item) return;
    const version = generation;
    const token = session.token;
    update({ approvalBusy: true, approvalNotice: '', approvalContent: null });
    try {
      const response = await request(`/api/approvals/${encodeURIComponent(actionId)}/${decision}`,
        { method: 'POST', token, controller: new AbortController() });
      if (!current(version)) return;
      if (response.status === 401) { reset('anonymous', expiredMessage); return; }
      // The content of a confidential file stays in memory until it is hidden, or logout.
      const content = response.data?.content;
      update({ approvalNotice: answerNotice(item.tool, response),
        approvalContent: typeof content === 'string' ? content : null });
    } catch {
      if (current(version)) update({ approvalNotice: answerNotice(item.tool, { ok: false }) });
    } finally {
      if (current(version)) {
        lockApprovals(version);
        // Off the screen at once: an answered request cannot be answered again.
        update({ approvalBusy: false, approvals: snapshot.approvals.filter(a => a.action_id !== actionId) });
        void loadApprovals();
        void loadDocuments();
        void loadEvents();
      }
    }
  }

  function hideApprovalContent() { update({ approvalContent: null, approvalNotice: '' }); }

  return {
    getSnapshot: () => snapshot,
    subscribe(listener) { listeners.add(listener); return () => listeners.delete(listener); },
    login, logout, loadEvents, loadDocuments, upload, chat, checkExpiry,
    newConversation, openConversation, deleteConversation, clearConversations, runSecurityTest,
    loadApprovals, answerApproval, hideApprovalContent,
    // One call without the AI: no button since AG-82, used by the end-to-end tests.
    simulate: documentId => send('/api/simulate', { tool: 'read_document', arguments: { document_id: documentId } }),
    dispose: () => reset(),
  };
}
