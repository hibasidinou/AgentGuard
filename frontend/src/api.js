/** Backend calls: fixed paths, no cookies, no redirects, no HTTP cache (AG-41). */
export const API = 'http://localhost:8000';
export const AUTH_TIMEOUT = 10000;
export const expiredMessage = 'Session expired or invalid. Sign in again.';
export const networkMessage = 'The AgentGuard server is not answering. Start the backend, then try again.';
// Same limit as the backend (DOCUMENT_MAX_BYTES): checked here only to warn early.
export const MAX_UPLOAD_BYTES = 64 * 1024;
export const UPLOAD_CLASSIFICATIONS = ['private', 'public', 'confidential'];

export function errorMessage(status) {
  if (status === 403) return 'You are not allowed to do this.';
  if (status === 422) return 'The request is not valid. Check what you entered.';
  if (status === 502 || status === 503) return 'The server cannot do this right now. Restart the backend, then try again.';
  return 'Request failed. Try again.';
}

/** The chat also depends on Ollama: say which part is down (AG-44). */
export function chatErrorMessage(status) {
  if (status === 503) return 'The AI model is not answering, or is too slow. Check that Ollama is open with qwen3:1.7b, then try again.';
  if (status === 502) return 'The AI model returned an error. Try again, or ask a shorter question.';
  return errorMessage(status);
}

/** Generic message for a refused upload: the server never says more to the user. */
export function uploadErrorMessage(status) {
  if (status === 409) return 'Upload quota reached.';
  if (status === 413) return 'File too large.';
  if (status === 422) return 'File rejected: only non-empty text files with a simple name are accepted.';
  return errorMessage(status);
}

export function validLogin(data) {
  return data && typeof data.access_token === 'string' && data.access_token.length <= 4096 &&
    /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(data.access_token) &&
    data.token_type === 'bearer' && Number.isInteger(data.expires_in) &&
    data.expires_in > 0 && data.expires_in <= 86400;
}

export function validIdentity(data) {
  return data && typeof data.username === 'string' && data.username.length > 0 &&
    ['intern', 'manager', 'admin'].includes(data.role);
}

/** One HTTP call. Never returns the body of an error (it may repeat sensitive input). */
export async function callApi(fetcher, path, { method = 'GET', token, body, signal } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetcher(API + path, { method, headers, credentials: 'omit',
    cache: 'no-store', redirect: 'error', signal,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  const data = response.ok && response.status !== 204 ? await response.json() : null;
  if (signal?.aborted) throw new Error('Request aborted');
  return { status: response.status, ok: response.ok, data };
}
