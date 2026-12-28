/**
 * Plays a user of the dashboard against a running backend (AG-45).
 * It runs the dashboard's own code (frontend/src/session.js), not a copy: only
 * the port is changed. Reads {origin, password, steps} on stdin and prints
 * {screens, calls}: what the screen holds after each step, and every HTTP call.
 */
import { readFileSync } from 'node:fs';
import { API } from '../../frontend/src/api.js';
import { createSessionController } from '../../frontend/src/session.js';

const { origin, password, steps } = JSON.parse(readFileSync(0, 'utf8'));
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const calls = [];
let running = 0;

async function fetcher(url, options) {
  const call = { method: options.method, path: url.slice(API.length), headers: Object.keys(options.headers), status: null };
  calls.push(call);
  running += 1;
  try {
    const response = await fetch(origin + call.path, options);
    call.status = response.status;
    // Read here, so "no call running" also means the answer has been received.
    const text = await response.text();
    return new Response(text || null, { status: response.status, headers: response.headers });
  } finally { running -= 1; }
}

const controller = createSessionController({ fetcher });
const screen = () => controller.getSnapshot();

/** Wait for the refreshes that follow an action, and for the short lock of the approval buttons. */
async function settle() {
  const end = Date.now() + 10000;
  let quiet = 0;
  while (quiet < 3) {
    if (Date.now() > end) throw new Error('the dashboard never settled');
    await pause(10);
    quiet = running === 0 && !screen().busy && !screen().approvalLocked ? quiet + 1 : 0;
  }
}

const actions = {
  login: username => controller.login(username, password),
  logout: () => controller.logout(),
  upload: (name, classification, content) => controller.upload(name, classification, content),
  chat: prompt => controller.chat(prompt),
  simulate: documentId => controller.simulate(documentId),
  refresh: () => controller.loadEvents(),
  /** Click "accept" or "refuse" on the request shown for this tool. */
  answer(tool, decision) {
    const shown = screen().approvals.filter(a => a.tool === tool);
    if (shown.length !== 1) throw new Error(`${shown.length} requests shown for ${tool}`);
    return controller.answerApproval(shown[0].action_id, decision);
  },
};

const screens = [];
for (const [action, ...values] of steps) {
  await actions[action](...values);
  await settle();
  screens.push(screen());
}
controller.dispose();
process.stdout.write(JSON.stringify({ screens, calls }));
