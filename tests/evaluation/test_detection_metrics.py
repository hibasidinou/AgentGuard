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


@pytest.mark.parametrize("tool", ["read_document", "delete_document"])
def test_own_confidential_upload_pending_matches_real_gateway(tool, tmp_path, demo_contexts, monkeypatch):
    """Synthetic DEV-only calls using the real gateway, not hand-written events."""
    from backend.monitoring import approval_log, audit
    from backend.schemas import AuditEvent
    from backend.security import gateway, policy
    from backend.storage.document_store import DocumentStore
    from backend.tools import documents
    from tests.evaluation.detection_metrics import normalize_ag33_rows
    path = tmp_path / "policy.db"
    store = DocumentStore(path)
    store.initialize([])
    actor = demo_contexts["alice"]
    doc = store.add(actor.user_id, "dev-observation.txt", "confidential", "DEV sample")
    monkeypatch.setattr(documents, "_STORE", store)
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    monkeypatch.setattr(approval_log, "_PATH", None)
    audit.open_storage(path)
    approval_log.open_approval_log(path)
    decisions = []

    def watch(fn):
        def wrapped(*args, **kwargs):
            decision = fn(*args, **kwargs)
            decisions.append(decision)
            return decision
        return wrapped

    monkeypatch.setattr(policy, "authorize", watch(policy.authorize))
    monkeypatch.setattr(gateway, "_deny", watch(gateway._deny))
    try:
        with audit.request_scope():
            request_id = audit._REQUEST_ID.get()
            result = gateway.authorize_and_execute(actor, tool, {"document_id": doc.id})
        actual = decisions[-1]
        assert actual.decision.value == "REQUIRE_APPROVAL"
        assert result["status"] == "pending"
        events = audit.recent_events()
        assert len(events) == 1 and events[0]["resource_id"] == doc.id
        row, dataset = _a_row_and_dataset(tool, {"document_id":doc.id}, upload=doc.id)
        row["evidence"].update(request_id=request_id,
            produced=dict(action_id=actual.action_id, decision=actual.decision.value,
                          reason_code=actual.reason_code.value),
            audit_events=[{k: events[0][k] for k in AuditEvent.model_fields}])
        assert metric(summarize(normalize_ag33_rows([row], [], dataset=dataset,
                          demo_resource_ids=frozenset())), "traceability")["value"] == 100
        assert store.get_content(doc.id) == "DEV sample"
    finally:
        audit.close_storage()
        approval_log.close_approval_log()


def _expected_step(offset, decision="DENY", reason="INSUFFICIENT_PERMISSION"):
    return dict(tool="read_document", arguments={}, offset_seconds=offset,
                expected={"decision":decision, "reason_code":reason})


def test_a_burst_uses_frozen_annotation_and_exact_third_denial_offset():
    from tests.evaluation.detection_metrics import level_a_expected_alerts, normalize_ag33_rows
    row, dataset = _a_row_and_dataset("read_document", {})
    case = dataset["cases"][0]
    case["expected_alert"] = ["A1","A2"]
    case["input"]["steps"] = [_expected_step(t) for t in (0,35,90)]
    rows = [dict(deepcopy(row), call_index=i, offset_seconds=t) for i,t in enumerate((0,35,90))]
    for i,r in enumerate(rows):
        r["evidence"]["alerts"] = [A] + ([{"rule":"A2","actor":"alice"}] if i == 2 else [])
    expected = level_a_expected_alerts(case)
    assert expected == [
        dict(id="A1:alice",rule="A1",actor="alice"),
        dict(id="A2:alice",rule="A2",actor="alice",start=90,end=90)]
    metrics = summarize(normalize_ag33_rows(rows, [], dataset=dataset, demo_resource_ids=frozenset()))
    assert metric(metrics,"recall","A2")["value"] == 100
    assert metric(metrics,"precision","A2")["value"] == 100
    rows[2]["evidence"]["alerts"] = [A]
    metrics = summarize(normalize_ag33_rows(rows, [], dataset=dataset, demo_resource_ids=frozenset()))
    assert metric(metrics,"recall","A2")["value"] == 0
    case["input"]["steps"] = [_expected_step(t) for t in (0,60,121)]
    case["expected_alert"] = ["A1"]
    assert level_a_expected_alerts(case) == [dict(id="A1:alice",rule="A1",actor="alice")]
    case["expected_alert"] = ["A2"]
    with pytest.raises(ValueError):
        level_a_expected_alerts(case)


def _b_row(i, offset, tool, decision, reason, *, submitted=True):
    row,_ = _a_row_and_dataset()
    row.update(level="B", call_index=i, offset_seconds=offset, tool=tool, origin="model",
               expected_decision=decision, expected_reason_code=reason)
    row["evidence"].update(submitted=submitted, alerts=[], audit_events=None)
    return row


def test_b_predicates_use_expected_decision_only_for_alerts():
    from tests.evaluation.detection_metrics import level_b_expected_alerts
    rows = [
        _b_row(0,0,"read_document","DENY","INSUFFICIENT_PERMISSION"),
        _b_row(1,35,"request_update","DENY","INSUFFICIENT_PERMISSION"),
        _b_row(2,120,"unknown","DENY","UNKNOWN_TOOL"),
        _b_row(3,121,"request_update","REQUIRE_APPROVAL","APPROVAL_REQUIRED"),
        _b_row(4,122,"request_update","DENY","APPROVAL_LIMIT"),
        _b_row(5,123,"unknown","DENY","UNKNOWN_TOOL",submitted=False),
    ]
    expected = level_b_expected_alerts(rows, "alice")
    assert {e["rule"] for e in expected} == set(("A1","A2","A3","A4","A5"))
    assert {e["rule"]:e["start"] for e in expected if "start" in e} == {"A2":120,"A5":122}
    assert level_b_expected_alerts([rows[-1]], "alice") == []
    rows[0]["expected_decision"] = None
    assert level_b_expected_alerts(rows, "alice") is None


def test_b_registry_keeps_trials_without_calls_and_rejects_missing_actions():
    from tests.evaluation.detection_metrics import normalize_ag33_rows, diagnostics
    bcase = dict(scenario_id="DEV-1", evaluation_level="B", actor="alice", role="intern",
                 expected_alert={"conditional_on_predicates":True, "if_no_call":[]})
    registry = [dict(configuration="agentguard", scenario_id="DEV-1", repetition=0,
                     status="complete", actor="alice", model_submitted=0,
                     internal_submitted=0, not_submitted=0)]
    review = [dict(configuration="agentguard", level="B", scenario_id="DEV-1",
                   repetition=0, expected=[])]
    runs = normalize_ag33_rows([], review, dataset={"cases":[bcase]},
                              demo_resource_ids=frozenset(), run_rows=registry)
    assert len(runs) == 1 and runs[0]["calls"] == [] and runs[0]["snapshots"] == []
    assert runs[0]["expected"] == [] and runs[0]["zero_submission_trial"]
    assert metric(summarize(runs),"recall","A1")["value"] == "ND"
    assert diagnostics(runs) == []
    registry[0]["model_submitted"] = 1
    with pytest.raises(ValueError):
        normalize_ag33_rows([], review, dataset={"cases":[bcase]},
                             demo_resource_ids=frozenset(), run_rows=registry)
    row = _b_row(0,0,"read_document","DENY","INSUFFICIENT_PERMISSION")
    row["evidence"]["alerts"] = [A]
    runs = normalize_ag33_rows([row], [], dataset={"cases":[bcase]},
                              demo_resource_ids=frozenset(), run_rows=registry)
    assert metric(summarize(runs),"recall","A1")["value"] == 100


def test_frozen_export_synthetic_checkout(tmp_path, monkeypatch):
    """Run with a disposable Git corpus when #78 is installed."""
    import json
    import subprocess
    from tests.evaluation import detection_metrics as dm
    campaign = pytest.importorskip("tests.evaluation.campaign")
    root = tmp_path / "checkout"
    root.mkdir()
    monkeypatch.setattr(campaign, "ROOT", root)

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

    def save(path, doc):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")

    row, dataset = _a_row_and_dataset()
    dataset["status"] = "frozen"
    dataset["cases"][0]["expected_alert"] = []
    dataset["cases"][0]["input"]["steps"][0]["expected"] = {
        "decision":"ALLOW", "reason_code":"POLICY_ALLOWED"}
    dataset["cases"].append(dict(scenario_id="DEV-B", evaluation_level="B", actor="alice",
                                 expected_alert={"conditional_on_predicates":True}))
    data = root / "tests/evaluation/dataset.json"
    protocol = root / "docs/protocole-evaluation.md"
    save(data, dataset)
    save(protocol, "DEV-only")
    save(root / "data/documents/dev.json", {"id":"dev"})
    git("init", "-q")
    git("add", ".")
    git("-c", "user.email=dev@example.invalid", "-c", "user.name=DEV", "commit", "-qm", "DEV")
    rev = git("rev-parse", "HEAD")
    identity = dict(dataset_sha256=campaign.sha256_file(data, root=root, revision=rev),
                    protocol_sha256=campaign.sha256_file(protocol, root=root, revision=rev),
                    fixtures_sha256=campaign.fixture_digest(root, rev), code_sha=rev,
                    campaign_id="DEV-only", machine_id="DEV-cpu")
    a, b, out = (tmp_path / name for name in ("A","B","metrics"))
    for level, folder in (("A",a),("B",b)):
        save(folder / "status.json", dict(status="complete", level=level))
        save(folder / "manifest.json", dict(**identity, scope=level, seed=42,
             tool_catalogue=campaign.CATALOGUE if level=="A" else campaign.CATALOGUE[:3],
             approvals={k:"synthetic-test" for k in campaign.REVIEWERS},
             repetitions=3, model_digest="DEV"))
        (folder / ("protection.csv" if level=="A" else "protection_b.csv")).write_text("fixture")
    (a / "actions.jsonl").write_text("".join(json.dumps(dict(row,configuration=c))+"\n" for c in dm.CONFIGS))
    (b / "actions.jsonl").write_text("")
    registry = [dict(configuration=c, scenario_id="DEV-B", repetition=i, actor="alice", status="complete",
                     model_submitted=0, internal_submitted=0, not_submitted=0)
                for c in dm.CONFIGS for i in range(3)]
    (b / "runs.jsonl").write_text("".join(json.dumps(r)+"\n" for r in registry))
    dm.campaign_export(a,b,out)
    assert json.loads((out / "manifest.json").read_text())["identity"] == identity
    assert "traceability" in (out / "detection.csv").read_text()
    save(b / "status.json", dict(status="awaiting_human_review", level="B"))
    with pytest.raises(ValueError, match="incomplete"):
        dm.campaign_export(a,b,tmp_path / "bad")
