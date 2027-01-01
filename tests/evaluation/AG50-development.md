# AG-50 — audit and alert measurement (development)

Malak's review: one activation per rule and actor per isolated scenario;
the episode ends at scenario end, even if a snapshot later lacks the
alert. No timing window for A1/A3/A4. A2: three DENY within 120 seconds
inclusive; A5: five REQUIRE_APPROVAL within 600 seconds inclusive or
DENY with APPROVAL_LIMIT. M09/E03 are reviewed annotations, not results.
`reviewed_threshold_onsets` computes first expected A2/A5 onsets from
independent annotated decisions and elapsed offsets. Reviewed timing
bounds for matching A2/A5 are separate from threshold windows; establish
bounds before the official run, without tuning them against alerts.

`normalize_ag33_rows(actions, reviewed_runs, dataset=dataset, demo_resource_ids=ids)`
consumes #78 actions JSONL and independently reviewed annotations, indexed by configuration, level,
scenario_id, repetition and call_index. Start from submitted calls, not
the audit log: require request_id, actor_id, session_role, tool_name,
resource_id, decision, reason_code. Match unknown and null exactly as
expected by the contract. If several dispatched calls share a request ID,
an independent action_id is required for each. Missing reference/capture
is NE; missing or incorrect event with capture available is incomplete.
Do not derive reference values from the audit being measured.

Each reviewed run has references (dictionary keyed by string call_index)
and expected (list of id, rule, actor; start/end for A2/A5 only).
Unknown expectations are null; reviewed absence is an empty list.
After #84, A references are reconstructed from the pinned dataset case,
call index/offset, server fixture identity, committed demo resource IDs and
the independently captured evidence.produced and request_id. Pass IDs
from the corpus pinned by the campaign manifest. No expected decision is
used for audit correlation. B uses the exported audit_reference and
checks it against evidence.produced and request_id. Missing capture is
NE, never filled from audit or annotations. A complete B run registry
for zero-call trials and official frozen data remain dependencies.

Development only: `python -m tests.evaluation.detection_metrics dev-runs.json development-detection.csv`
where dev-runs.json contains status=development_only and normalized runs.
No official result or dataset change. No actual model or gateway calls.
