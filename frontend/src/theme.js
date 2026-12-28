/** Light or dark display (AG-82). Only this choice is kept in the browser: never a token, a question or a file. */
const KEY = 'agentguard-theme';
export const THEMES = ['light', 'dark'];

/** The saved choice, or else the one of the computer. */
export function readTheme(storage, prefersDark) {
  let saved = null;
  try { saved = storage.getItem(KEY); } catch { /* storage blocked: follow the computer */ }
  return THEMES.includes(saved) ? saved : prefersDark ? 'dark' : 'light';
}

export function saveTheme(storage, theme) {
  try { storage.setItem(KEY, theme); } catch { /* the choice lasts until the page is closed */ }
}
