# Alert severity and priority levels (AG-39)

Code: `backend/monitoring/severity.py`, thresholds in `backend/config.py`,
tests in `tests/monitoring/test_severity.py`. Rules A1 to A5 themselves:
`backend/monitoring/alerts.py` (AG-38, AG-79).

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
| A5 approval fatigue (≥ 5 requests in 10 min, or limit reached) | low | medium | high | high |

Exception: A3 is **critical at once** when a change really ran without a valid
approval (AG-79).

`count` is the number of matching events of one user among the newest 500
events (for A2 and A5: the biggest group that fits in the time window).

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
- **A5 starts low.** An approval request is normal, and nothing was refused or
  leaked. But a person asked again and again ends up accepting without reading
  (OWASP agentic threats, human-agent trust exploitation), so the level rises
  with the number of requests. It stops at high: each action was still shown to
  the user. 10 minutes is the lifetime of a request, and 5 is above the limit
  of 3 pending requests, so it only counts users who keep receiving new ones.
- **A change without approval is critical at once.** The other alerts are about
  attempts that were stopped. This one means a control was bypassed.
- **Repeats raise the level** because one refusal can be an accident, while
  five or ten of the same kind by the same user are a deliberate pattern.
  5 and 10 are round numbers above the A2 trigger (3), chosen for the demo;
  they are settings, not measured values, and the evaluation (AG-50) can
  revisit them.

## What the level never uses

The level depends only on the rule, the count and, for A3, whether the change
ran without approval. It never reads a document
ID, name or classification, so an alert's level reveals nothing more than the
alert itself (decision D5 of `docs/contrat-documents.md`).
