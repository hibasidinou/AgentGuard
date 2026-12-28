/** Timing of the chat animations (AG-82). Purely visual: the server sends the whole answer at once. */
export const WORD_MS = 28;
export const MAX_REVEAL_MS = 1500; // a long answer never makes the user wait longer than this

/** Words and the spaces between them, so that joining them gives the same text back. */
export function splitWords(text) { return text.match(/\s*\S+|\s+$/g) ?? []; }

/** How many of `total` words are visible `elapsed` ms after the answer arrived. */
export function visibleWords(elapsed, total) {
  const duration = Math.min(total * WORD_MS, MAX_REVEAL_MS);
  if (duration <= 0 || elapsed >= duration) return total;
  return Math.max(1, Math.floor(total * Math.max(0, elapsed) / duration));
}

/** The user asked the computer for fewer animations. */
export function prefersReducedMotion() {
  return globalThis.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
}
