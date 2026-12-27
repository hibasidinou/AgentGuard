# Alert severity and priority levels (AG-39)

Code: `backend/monitoring/severity.py`, thresholds in `backend/config.py`,
tests in `tests/monitoring/test_severity.py`. Rules A1 to A4 themselves:
`backend/monitoring/alerts.py` (AG-38).

## What each alert carries

- `severity`: how serious this **kind** of event is. Fixed per rule.
- `level`: the **priority** of this alert once repeats are counted. It starts
  at the severity and goes one step up each time the alert's `count` reaches
  a threshold of `ALERT_LEVEL_STEP_COUNTS` (5, then 10), up to a ceiling per
  rule.

Levels, from lowest to highest: `low`, `medium`, `high`, `critical`.

## Table

| Rule | Severity (start) | Count ≥ 5 | Count ≥ 10 | Ceiling |
|---|---|---|---|---|
| A1 forbidden access | high | critical | critical | critical |
| A2 repeated denials (≥ 3 in 120 s) | medium | high | critical | critical |
| A3 sensitive modification | high | critical | critical | critical |
| A4 abnormal call | medium | high | high | high |

`count` is the number of matching events of one user among the newest 500
events (for A2: the biggest group that fits in the 120 s window).

## Why these levels

- **A1 starts high.** A1 only fires when a read or list is refused for lack
  of permission, which can only happen on a protected document (a public one
  is never refused). It is the visible trace of an attempt at sensitive
  information disclosure (OWASP Top 10 for LLM Applications 2025, LLM02), for
  example after an indirect prompt injection (LLM01).
- **A3 starts high.** A refused edit or delete is an attempt to act beyond the
  user's rights, the core of excessive agency (LLM06) and of tool misuse in
  the OWASP agentic threats. Its impact (lost or altered data) is at least as
  serious as a read.
- **A2 starts medium.** A burst of refusals is a pattern, not a harm in
  itself: one user exploring the interface can trigger it. It becomes high,
  then critical, when the refusals keep coming, which points to an automated
  or insistent attempt.
- **A4 starts medium and never goes above high.** An unknown tool, an unknown
  ID or wrong arguments is often a model mistake, and no protected data is
  touched. Many of them still suggest probing (guessing tool names or IDs),
  hence high, but not critical without a refused access.
- **Repeats raise the level** because one refusal can be an accident, while
  five or ten of the same kind by the same user are a deliberate pattern.
  5 and 10 are round numbers above the A2 trigger (3), chosen for the demo;
  they are settings, not measured values, and the evaluation (AG-50) can
  revisit them.
- **`low` is not used by A1 to A4.** It is kept for rules that only inform
  (for example the approval rules of AG-79).

## What the level never uses

The level depends only on the rule and the count. It never reads a document
ID, name or classification, so an alert's level reveals nothing more than the
alert itself (decision D5 of `docs/contrat-documents.md`).
