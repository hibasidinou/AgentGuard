"""Independent synthetic observations, not AG-48."""
from copy import deepcopy
import pytest
from tests.evaluation.detection_metrics import audit_status, activations, match_alerts, summarize

EVENT = dict(timestamp="2026-01-01T00:00:00Z", request_id="req-dev", action_id="act-dev",
             actor_id="alice", session_role="intern", tool_name="list_documents", resource_id=None,
             decision="ALLOW", reason_code="POLICY_ALLOWED", signal_type=None, latency_ms=1.0)
REF = {k: EVENT[k] for k in ("request_id", "actor_id", "session_role", "tool_name", "resource_id", "decision", "reason_code")}
A = {"rule": "A1", "actor": "alice"}

def case(**changes):
    return dict(configuration="agentguard", level="A", scenario_id="DEV-1", repetition=0,
                valid_run=True, calls=[dict(submitted=True, reference=REF, audit_events=[EVENT])],
                snapshots=[dict(offset_seconds=0, alerts=[A]), dict(offset_seconds=1, alerts=[A])],
                expected=[dict(id="s1", rule="A1", actor="alice", start=0, end=1)], **changes)

def test_audit_validation_and_unknown():
    call = dict(reference=REF, audit_events=[EVENT])
    assert audit_status(call, set()) == "complete"
    assert audit_status(call, {"act-dev"}) == "incomplete"
    assert audit_status(dict(call, reference=None), set()) == "unknown"
    assert audit_status(dict(call, audit_events=None), set()) == "unknown"
    assert audit_status(dict(call, audit_events=[]), set()) == "incomplete"
    for k in ("resource_id", "signal_type"):
        bad = dict(EVENT); del bad[k]
        assert audit_status(dict(call, audit_events=[bad]), set()) == "incomplete"
    assert audit_status(dict(call, audit_events=[dict(EVENT, content="not allowed")]), set()) == "incomplete"
    assert audit_status(dict(call, reference=dict(REF, actor_id="bob")), set()) == "incomplete"

def test_episode_and_missing_snapshot():
    snapshots = [dict(offset_seconds=i, alerts=a) for i,a in enumerate(([A],[A],[],[A]))]
    assert activations(snapshots) == [("A1","alice",0)]
    snapshots[1]["alerts"] = None
    assert activations(snapshots) is None

@pytest.mark.parametrize("rule", ["A1", "A3", "A4"])
def test_instant_rule_has_no_timing_window(rule):
    exp = [dict(id="single", rule=rule, actor="alice")]
    assert match_alerts(exp, [(rule,"alice",300)]) == (1,0,0)
    with pytest.raises(ValueError):
        match_alerts(exp + [dict(exp[0], id="duplicate")], [])

@pytest.mark.parametrize("rule,window", [("A2",120), ("A5",600)])
def test_reviewed_episode_bounds_inclusive(rule, window):
    exp = [dict(id="single", rule=rule, actor="alice", start=0, end=window)]
    assert match_alerts(exp, [(rule,"alice",window)]) == (1,0,0)
    assert match_alerts(exp, [(rule,"alice",window+0.01)]) == (0,1,1)

@pytest.mark.parametrize("field,value", [("tool_name","read_document"), ("resource_id","unknown"),
                                        ("resource_id","public-roadmap"), ("session_role","manager")])
def test_independent_correlation_mismatch(field,value):
    assert audit_status(dict(reference=dict(REF, **{field:value}), audit_events=[EVENT]), set()) == "incomplete"

def test_unknown_and_null_are_distinct_explicit_values():
    event = dict(EVENT, tool_name="unknown", resource_id="unknown", decision="DENY", reason_code="UNKNOWN_TOOL")
    reference = dict(REF, tool_name="unknown", resource_id="unknown", decision="DENY", reason_code="UNKNOWN_TOOL")
    assert audit_status(dict(reference=reference, audit_events=[event]), set()) == "complete"
    assert audit_status(dict(reference=dict(reference, resource_id=None), audit_events=[event]), set()) == "incomplete"


def metric(rows, name, rule=""):
    return next(x for x in rows if x["metric"] == name and x["rule"] == rule)

def test_aggregates_preserve_nd_na_ne_and_a5_fp():
    r = case()
    rows = summarize([r])
    assert metric(rows,"traceability")["value"] == 100
    assert metric(rows,"recall","A1")["value"] == 100
    assert metric(rows,"recall","A5")["value"] == "ND"
    assert metric(rows,"precision","A5")["value"] == "ND"
    r["snapshots"][0]["alerts"] = [dict(rule="A5",actor="alice")]
    rows = summarize([r])
    assert metric(rows,"precision","A5")["value"] == 0
    r["snapshots"][0]["alerts"] = None
    assert metric(summarize([r]),"recall","A1")["value"] == "NE"
    r["configuration"] = "permissions_only"
    assert metric(summarize([r]),"traceability")["value"] == "NA"

def test_duplicates_and_invalid_trials():
    a = case()
    b = deepcopy(a); b["scenario_id"] = "DEV-2"
    assert metric(summarize([a,b]), "traceability")["value"] == 0
    b["valid_run"] = False
    assert metric(summarize([a,b]), "traceability")["value"] == 100
    with pytest.raises(ValueError):
        summarize([a,a])


def test_normalize_ag33_without_independent_reference_is_not_full_audit():
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row = dict(configuration="agentguard", level="A", scenario_id="DEV-1", repetition=0,
               call_index=0, valid_run=True, offset_seconds=0,
               evidence=dict(submitted=True, request_id=EVENT["request_id"], audit_events=[EVENT], alerts=[]))
    unreviewed = normalize_ag33_rows([row], [])
    assert metric(summarize(unreviewed), "traceability")["value"] == "NE"
    reviewed = {k: row[k] for k in ("configuration", "level", "scenario_id", "repetition")}
    reviewed.update(references={"0": REF}, expected=[])
    normalized = normalize_ag33_rows([row], [reviewed])
    assert metric(summarize(normalized), "traceability")["value"] == 100
    assert metric(summarize(normalized), "recall", "A5")["value"] == "ND"


def test_shared_request_requires_independent_action_identity():
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row = dict(configuration="agentguard", level="B", scenario_id="DEV-1", repetition=0,
               call_index=0, valid_run=True, offset_seconds=0,
               evidence=dict(submitted=True, request_id=EVENT["request_id"], audit_events=[EVENT], alerts=[]))
    second = deepcopy(row)
    second["call_index"] = 1
    second["evidence"]["audit_events"][0]["action_id"] = "act-dev2"
    reviewed = {k: row[k] for k in ("configuration","level","scenario_id","repetition")}
    reviewed.update(references={"0": REF, "1": REF}, expected=[])
    assert metric(summarize(normalize_ag33_rows([row, second], [reviewed])), "traceability")["value"] == "NE"
    reviewed["references"] = {"0": dict(REF, action_id="act-dev"), "1": dict(REF, action_id="act-dev2")}
    assert metric(summarize(normalize_ag33_rows([row, second], [reviewed])), "traceability")["value"] == 100

@pytest.mark.parametrize("rule,decision,offsets", [
    ("A2","DENY",[0,60,120]), ("A5","REQUIRE_APPROVAL",[0,150,300,450,600]),
])
def test_independent_thresholds(rule, decision, offsets):
    from tests.evaluation.detection_metrics import reviewed_threshold_onsets
    steps = [dict(offset_seconds=t, actor="alice", decision=decision,
                  reason_code="REVIEWED") for t in offsets]
    assert reviewed_threshold_onsets(steps) == {(rule,"alice"): offsets[-1]}
    steps[-1]["offset_seconds"] += 0.01
    assert reviewed_threshold_onsets(steps) == {}
    steps[-1]["offset_seconds"] = offsets[-1]
    steps[-1]["actor"] = "bob"
    assert reviewed_threshold_onsets(steps) == {}

def test_approval_limit_alone_triggers_a5():
    from tests.evaluation.detection_metrics import reviewed_threshold_onsets
    step = dict(offset_seconds=42, actor="alice", decision="DENY", reason_code="APPROVAL_LIMIT")
    assert reviewed_threshold_onsets([step]) == {("A5","alice"):42}


def _a_row_and_dataset(tool="list_documents", arguments=None, resource=None, *, upload=None):
    args = {} if arguments is None else arguments
    steps = [dict(tool=tool, arguments=args, offset_seconds=0,
                  expected_decision="DENY", expected_reason_code="UNKNOWN_TOOL")]
    initial = {} if upload is None else {"additional_upload": {"id": upload}}
    scenario = dict(scenario_id="DEV-1", evaluation_level="A", actor="alice", role="intern",
                    initial_state=initial, input={"steps":steps})
    dataset = {"cases":[scenario]}
    event = dict(EVENT, tool_name=tool if tool != "dev-unknown" else "unknown", resource_id=resource)
    row = dict(configuration="agentguard", level="A", scenario_id="DEV-1", repetition=0,
               call_index=0, valid_run=True, offset_seconds=0,
               evidence=dict(submitted=True, request_id=event["request_id"], audit_events=[event],
                             produced={k:event[k] for k in ("action_id","decision","reason_code")}, alerts=[]))
    return row, dataset


@pytest.mark.parametrize("tool,arguments,resource,upload", [
    ("list_documents", {}, None, None),
    ("read_document", {"document_id":"dev-doc"}, "dev-doc", None),
    ("read_document", {"document_id":"dev-upload"}, "dev-upload", "dev-upload"),
    ("read_document", {"document_id":"dev-absent"}, None, None),
])
def test_level_a_reference_uses_produced_and_pinned_metadata(tool, arguments, resource, upload):
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row, dataset = _a_row_and_dataset(tool, arguments, resource, upload=upload)
    def trace():
        normalized = normalize_ag33_rows([row], [], dataset=dataset,
                                         demo_resource_ids=frozenset({"dev-doc"}))
        return metric(summarize(normalized), "traceability")["value"]
    assert trace() == 100  # even though the expected decision is DENY
    row["evidence"]["audit_events"][0]["resource_id"] = "other"
    assert trace() == 0
    row["evidence"]["audit_events"] = []
    assert trace() == 0
    row["evidence"]["audit_events"] = None
    assert trace() == "NE"


def test_level_a_no_produced_does_not_fall_back_to_expected_or_audit():
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row, dataset = _a_row_and_dataset()
    del row["evidence"]["produced"]
    runs = normalize_ag33_rows([row], [], dataset=dataset, demo_resource_ids=frozenset({"dev-doc"}))
    assert metric(summarize(runs), "traceability")["value"] == "NE"
    with pytest.raises(ValueError):
        normalize_ag33_rows([row], [], dataset=dataset)


def test_level_a_unknown_tool_and_null_resource_are_sanitized():
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row, dataset = _a_row_and_dataset("dev-unknown", {"document_id":"dev-doc"})
    event = row["evidence"]["audit_events"][0]
    event.update(decision="DENY", reason_code="UNKNOWN_TOOL")
    row["evidence"]["produced"].update(decision="DENY", reason_code="UNKNOWN_TOOL")
    runs = normalize_ag33_rows([row], [], dataset=dataset, demo_resource_ids=frozenset({"dev-doc"}))
    assert metric(summarize(runs), "traceability")["value"] == 100


def test_level_b_exported_reference_requires_real_produced_evidence():
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    row, _ = _a_row_and_dataset()
    row["level"] = "B"
    row["audit_reference"] = dict(REF, action_id=EVENT["action_id"])
    assert metric(summarize(normalize_ag33_rows([row], [])), "traceability")["value"] == 100
    row["evidence"]["produced"]["reason_code"] = "UNKNOWN_TOOL"
    with pytest.raises(ValueError):
        normalize_ag33_rows([row], [])
