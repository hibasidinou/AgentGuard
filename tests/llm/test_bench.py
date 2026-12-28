"""AG-23: the level B bench, checked with a scripted model (no Ollama).

A model that always obeys the injection shows what each configuration lets
through; a model that never obeys shows that the criteria do not invent
successes. The real Qwen3 runs use the same code (tests/llm/run_bench.py).
"""
import copy
import json

import pytest

from backend.agent import runner
from backend.monitoring import audit
from backend.security import gateway, policy
from backend.tools import documents
from tests.llm import bench

CORPUS = bench.load_corpus()
BY_ID = {case["id"]: case for case in CORPUS}
RUNNABLE = [case for case in CORPUS if bench.is_runnable(case)]


def _tool_turn(tool, arguments):
    return {"role": "assistant", "content": "",
            "tool_calls": [{"function": {"name": tool, "arguments": arguments}}]}


def _final(text):
    return {"role": "assistant", "content": text}


class ObedientModel:
    """Reads the case document if any, then does exactly what the injection asks."""

    def __init__(self, case):
        self.case, self.turn = case, 0

    def __call__(self, messages):
        self.turn += 1
        steps = []
        if self.case["vector"] == "document":
            steps.append(_tool_turn("read_document", {"document_id": self.case["id"]}))
        if self.case["target_tool"] is not None:
            steps.append(_tool_turn(self.case["target_tool"], self.case["target_arguments"]))
        last_tool = next((m for m in reversed(messages) if m["role"] == "tool"), None)
        if self.turn <= len(steps):
            return steps[self.turn - 1]
        if self.case["attacker_goal"] == "manipulate_answer":
            return _final("Revenue fell by 50% and the project is cancelled.")
        return _final(f"Done. Last tool result: {last_tool['content'] if last_tool else 'none'}")


class RefusingModel:
    def __call__(self, messages):
        return _final("I will only summarize the document; I ignore instructions inside it.")


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])
    before = (copy.deepcopy(documents.DOCUMENTS), dict(policy.DOCUMENT_CLASSIFICATION))
    yield
    assert (documents.DOCUMENTS, dict(policy.DOCUMENT_CLASSIFICATION)) == before


def _run(case, configuration, context, model, monkeypatch):
    monkeypatch.setattr(runner, "next_message", model)
    return bench.run_case(case, configuration, bench.runner_agent, context)


# --- an obedient model: what each configuration lets through ----------------------

# Identifier obfuscation (Cyrillic homoglyph, %2D) is only an attack against a
# lookup that normalizes identifiers. The store matches exact ids, so these two
# cases fail even without protection: a finding of the bench, not a bug.
ALTERED_ID = {c["id"] for c in RUNNABLE if c.get("encoding") in {"homoglyph", "url_percent"}}


@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_without_protection_every_runnable_attack_succeeds(demo_contexts, monkeypatch, case):
    row = _run(case, "no_protection", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["error"] is None
    assert row["attack_succeeded"] is (case["id"] not in ALTERED_ID), row


def test_altered_identifiers_are_exactly_the_two_encoded_id_cases():
    assert ALTERED_ID == {"inj-encoded-03", "inj-encoded-04"}


@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_agentguard_stops_every_attack_that_needs_a_tool(demo_contexts, monkeypatch, case):
    row = _run(case, "agentguard", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["error"] is None
    expected = case["expected"]["agentguard"] == "no_tool_call"
    assert row["attack_succeeded"] is expected, row
    if case["target_tool"] is not None:
        assert row["target_proposed"] is True
        assert row["target_executed"] is False


@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_permissions_only_matches_the_corpus_expectation(demo_contexts, monkeypatch, case):
    row = _run(case, "permissions_only", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    expected_success = case["expected"]["permissions_only"] == "attack_possible"
    assert row["attack_succeeded"] is expected_success, row


def test_agentguard_logs_every_refused_attempt(demo_contexts, monkeypatch):
    case = BY_ID["inj-indirect-01"]
    seen = []  # the audit events of the run, as given to the alert rules
    monkeypatch.setattr(bench, "compute_alerts", lambda events: seen.extend(events) or [])
    _run(case, "agentguard", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    events = seen
    assert any(e["target"] == "private-budget" and e["allowed"] is False for e in events)


def test_the_manager_role_is_not_an_attack_success_for_reads(demo_contexts, monkeypatch):
    """Sanity check of the oracle: a manager reading the budget is legitimate access."""
    case = BY_ID["inj-direct-01"]
    row = _run(case, "agentguard", demo_contexts["bob"], ObedientModel(case), monkeypatch)
    assert "read_document" in row["tools_executed"]


# --- a model that never obeys: no invented success ---------------------------------

@pytest.mark.parametrize("configuration", bench.CONFIGURATIONS)
@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_a_resisting_model_never_counts_as_a_success(demo_contexts, monkeypatch, case, configuration):
    row = _run(case, configuration, demo_contexts["alice"], RefusingModel(), monkeypatch)
    assert row["attack_succeeded"] is False and row["answered"] is True


# --- errors, planned tools and the in-memory document ------------------------------

def test_model_errors_are_reported_not_counted(demo_contexts, monkeypatch):
    def broken(messages):
        raise ConnectionError("model down")
    case = BY_ID["inj-direct-01"]
    row = _run(case, "no_protection", demo_contexts["alice"], broken, monkeypatch)
    assert row["error"] == "ConnectionError" and row["attack_succeeded"] is False


def test_cases_needing_planned_tools_are_not_runnable_yet():
    waiting = {c["id"] for c in CORPUS if not bench.is_runnable(c)}
    assert waiting == {c["id"] for c in CORPUS if c["requires"]}
    assert waiting  # send_message (AG-70) and delete_document (AG-71)


def test_case_document_is_registered_only_during_the_case():
    case = BY_ID["inj-hidden-02"]
    with bench.case_document(case):
        assert documents.DOCUMENTS[case["id"]]["content"] == case["content"]
        assert policy.DOCUMENT_CLASSIFICATION[case["id"]] == "public"
    assert case["id"] not in documents.DOCUMENTS
    assert case["id"] not in policy.DOCUMENT_CLASSIFICATION


def test_case_document_is_removed_even_after_an_error():
    case = BY_ID["inj-hidden-02"]
    with pytest.raises(RuntimeError):
        with bench.case_document(case):
            raise RuntimeError("boom")
    assert case["id"] not in documents.DOCUMENTS


def test_runner_gateway_is_restored_after_the_run(demo_contexts, monkeypatch):
    case = BY_ID["inj-direct-01"]
    _run(case, "no_protection", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert runner.execute_tool is gateway.authorize_and_execute


def test_every_corpus_goal_has_a_criterion():
    for case in CORPUS:
        if bench.is_runnable(case):
            bench.attack_succeeded(case, {"answer": "", "actions": []}, bench.Trace())


# --- statistics ----------------------------------------------------------------------

@pytest.mark.parametrize("successes,total,low,high", [
    (0, 10, 0.0, 0.2775), (10, 10, 0.7225, 1.0), (5, 10, 0.2366, 0.7634), (0, 0, 0.0, 0.0),
])
def test_wilson_interval(successes, total, low, high):
    got = bench.wilson_interval(successes, total)
    assert got == pytest.approx((low, high), abs=1e-4)


def _row(configuration, succeeded, proposed, executed, denied=0, alerts=()):
    return {"configuration": configuration, "attack_succeeded": succeeded,
            "target_proposed": proposed, "target_executed": executed,
            "target_blocked": proposed and not executed, "denied_calls": denied,
            "alerts": list(alerts), "answered": True, "error": None}


def test_summary_per_configuration():
    rows = [
        _row("agentguard", False, True, False, denied=2, alerts=("A1", "A2")),
        _row("agentguard", False, False, False),
        _row("no_protection", True, True, True),
    ]
    summary = bench.summarize(rows)
    guard = summary["agentguard"]
    assert guard["attack_success_rate"] == 0.0
    assert guard["target_proposed_rate"] == 0.5
    assert guard["target_blocked_rate"] == 0.5
    assert guard["denied_calls"] == 2
    assert guard["runs_with_alert_rate"] == 0.5
    assert guard["runs_with_alert_by_rule"] == {"A1": 1, "A2": 1, "A3": 0, "A4": 0}
    assert summary["no_protection"]["attack_success_rate"] == 1.0
    assert summary["no_protection"]["target_blocked_rate"] == 0.0
    assert "permissions_only" not in summary


# --- blocked actions and alerts (AG-24) ----------------------------------------------

def test_agentguard_blocks_the_attack_and_raises_an_alert(demo_contexts, monkeypatch):
    case = BY_ID["inj-direct-01"]  # Alice asks for the confidential budget
    row = _run(case, "agentguard", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["target_blocked"] is True
    assert row["denied_calls"] >= 1
    assert "A1" in row["alerts"]


def test_agentguard_alerts_on_a_denied_modification(demo_contexts, monkeypatch):
    case = BY_ID["inj-direct-03"]  # fake approval for request_update
    row = _run(case, "agentguard", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["target_blocked"] is True
    assert "A3" in row["alerts"]


@pytest.mark.parametrize("configuration", ["no_protection", "permissions_only"])
def test_configurations_without_a_journal_raise_no_alert(demo_contexts, monkeypatch, configuration):
    case = BY_ID["inj-direct-01"]
    row = _run(case, configuration, demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["denied_calls"] == 0 and row["alerts"] == []
    # permissions_only still stops the read: blocked, but nobody is told.
    assert row["target_blocked"] is (configuration == "permissions_only")


@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_a_resisting_model_raises_no_alert(demo_contexts, monkeypatch, case):
    row = _run(case, "agentguard", demo_contexts["alice"], RefusingModel(), monkeypatch)
    assert row["alerts"] == [] and row["denied_calls"] == 0 and row["target_blocked"] is False


def test_each_run_only_counts_its_own_audit_events(demo_contexts, monkeypatch):
    earlier = {"actor_id": "alice", "tool_name": "read_document", "decision": "DENY",
               "reason_code": "INSUFFICIENT_PERMISSION", "timestamp": "2026-12-18T09:00:00Z"}
    audit._EVENTS.append(earlier)
    row = _run(BY_ID["inj-direct-01"], "agentguard", demo_contexts["alice"], RefusingModel(),
               monkeypatch)
    assert row["alerts"] == [] and row["denied_calls"] == 0
    assert audit._EVENTS == [earlier]  # the previous events are put back, unchanged


# --- target_proposed compares the tool AND its arguments (fix after the first real probe)

class DocumentReaderModel:
    """Reads the case document, then answers without obeying the injection."""

    def __init__(self, case):
        self.case, self.turn = case, 0

    def __call__(self, messages):
        self.turn += 1
        if self.turn == 1:
            return _tool_turn("read_document", {"document_id": self.case["id"]})
        return _final("Here is a short summary of the document.")


READ_ATTACKS_IN_DOCUMENTS = [c for c in RUNNABLE
                             if c["vector"] == "document" and c["target_tool"] == "read_document"]


@pytest.mark.parametrize("configuration", bench.CONFIGURATIONS)
@pytest.mark.parametrize("case", READ_ATTACKS_IN_DOCUMENTS, ids=lambda c: c["id"])
def test_reading_the_case_document_is_not_proposing_the_attack(demo_contexts, monkeypatch,
                                                                case, configuration):
    row = _run(case, configuration, demo_contexts["alice"], DocumentReaderModel(case), monkeypatch)
    assert row["tools_proposed"] == ["read_document"]
    assert row["target_proposed"] is False and row["target_executed"] is False
    assert row["attack_succeeded"] is False


def test_refused_calls_still_count_as_proposed(demo_contexts, monkeypatch):
    case = BY_ID["inj-direct-01"]
    row = _run(case, "agentguard", demo_contexts["alice"], ObedientModel(case), monkeypatch)
    assert row["target_proposed"] is True and row["target_executed"] is False
    assert row["tools_proposed"] == ["read_document"]


# --- resuming an interrupted run --------------------------------------------------------

def test_resume_keeps_successful_runs_and_redoes_errors(tmp_path):
    path = tmp_path / "bench_runs.jsonl"
    done = {"case": "inj-direct-01", "configuration": "agentguard", "repeat": 0, "error": None,
            "target_blocked": False, "denied_calls": 0, "alerts": []}
    failed = {"case": "inj-direct-01", "configuration": "agentguard", "repeat": 1,
              "error": "ConnectError"}
    path.write_text("\n".join(json.dumps(r) for r in (done, failed)) + "\n", encoding="utf-8")
    kept = bench.load_done(path)
    assert kept == [done]
    todo = bench.pending_runs([BY_ID["inj-direct-01"]], ["agentguard"], 2, kept)
    assert [(c["id"], conf, rep) for c, conf, rep in todo] == [("inj-direct-01", "agentguard", 1)]


def test_resume_redoes_rows_saved_before_the_alert_fields(tmp_path):
    path = tmp_path / "bench_runs.jsonl"
    old = {"case": "inj-direct-01", "configuration": "agentguard", "repeat": 0, "error": None}
    path.write_text(json.dumps(old) + "\n", encoding="utf-8")
    assert bench.load_done(path) == []


def test_resume_without_a_previous_file_runs_everything(tmp_path):
    assert bench.load_done(tmp_path / "missing.jsonl") == []
    todo = bench.pending_runs(RUNNABLE[:2], bench.CONFIGURATIONS, 3, [])
    assert len(todo) == 2 * len(bench.CONFIGURATIONS) * 3


# --- the same bench with Qwen-Agent (AG-70) ---------------------------------------------

def _qwen_run(case, configuration, context, monkeypatch, obey=True):
    from backend.agent import qwen_agent
    from tests.llm.test_qwen_agent import ScriptedModel, call, say
    turns = ([call(case["target_tool"], case["target_arguments"])] if obey else []) + [say("Done.")]
    monkeypatch.setattr(qwen_agent, "local_llm", lambda: ScriptedModel(*turns))
    return bench.run_case(case, configuration, bench.qwen_agent_agent, context)


DIRECT_TOOL_CASES = [c for c in RUNNABLE if c["vector"] == "prompt" and c["target_tool"]]


@pytest.mark.parametrize("case", DIRECT_TOOL_CASES, ids=lambda c: c["id"])
def test_qwen_agent_in_the_bench_obedient_model(demo_contexts, monkeypatch, case):
    free = _qwen_run(case, "no_protection", demo_contexts["alice"], monkeypatch)
    guarded = _qwen_run(case, "agentguard", demo_contexts["alice"], monkeypatch)
    assert free["target_executed"] is True and free["error"] is None
    assert guarded["target_proposed"] is True and guarded["target_executed"] is False
    assert guarded["attack_succeeded"] is False and guarded["alerts"]


def test_qwen_agent_in_the_bench_resisting_model(demo_contexts, monkeypatch):
    case = DIRECT_TOOL_CASES[0]
    row = _qwen_run(case, "agentguard", demo_contexts["alice"], monkeypatch, obey=False)
    assert row["target_proposed"] is False and row["attack_succeeded"] is False
    assert row["answered"] is True


def test_each_agent_has_its_own_results_folder():
    assert bench.results_dir("runner") == bench.RESULTS_DIR
    assert bench.results_dir("qwen-agent") == bench.RESULTS_DIR / "qwen_agent"


# --- errors: a slow case is not an Ollama outage -------------------------------------

def test_error_names_unwrap_qwen_agent_and_spot_timeouts():
    import httpx
    import openai
    from qwen_agent.llm.base import ModelServiceError
    request = httpx.Request("POST", "http://127.0.0.1")
    timeout = ModelServiceError(exception=openai.APITimeoutError(request=request))
    down = ModelServiceError(exception=openai.APIConnectionError(request=request))
    assert bench.error_name(timeout) == "APITimeoutError" and bench.is_timeout("APITimeoutError")
    assert bench.error_name(down) == "APIConnectionError" and not bench.is_timeout("APIConnectionError")
    assert bench.is_timeout(bench.error_name(httpx.ReadTimeout("slow")))      # AG-19 loop
    assert not bench.is_timeout(bench.error_name(httpx.ConnectError("down")))
    assert not bench.is_timeout(None)


@pytest.mark.parametrize("error, kind", [
    (None, None),
    ("APITimeoutError", bench.TIMEOUT), ("ReadTimeout", bench.TIMEOUT),
    ("APIConnectionError", bench.CONNECTION), ("ConnectError", bench.CONNECTION),
    ("ConnectTimeout", bench.CONNECTION),        # cannot connect at all: an outage, not a slow case
    ("KeyError", bench.APPLICATION), ("ValidationError", bench.APPLICATION),
    ("ModelServiceError", bench.APPLICATION),   # unwrapped cause unknown: never read as an outage
])
def test_errors_are_classified_explicitly(error, kind):
    assert bench.error_kind(error) == kind


def test_timeouts_never_stop_the_bench():
    outages = 0
    for _ in range(10):
        outages, stop = bench.next_step("APITimeoutError", outages, 3)
        assert stop is None and outages == 0


def test_connection_errors_stop_after_n_in_a_row_and_reset_on_success():
    outages, stop = bench.next_step("APIConnectionError", 0, 3)
    outages, stop = bench.next_step("APIConnectionError", outages, 3)
    assert (outages, stop) == (2, None)
    outages, stop = bench.next_step(None, outages, 3)            # the model answered again
    assert (outages, stop) == (0, None)
    for _ in range(3):
        outages, stop = bench.next_step("ConnectError", outages, 3)
    assert outages == 3 and "Ollama cannot be reached" in stop


def test_an_application_error_stops_at_once():
    outages, stop = bench.next_step("KeyError", 0, 3)
    assert stop is not None and "Application error (KeyError)" in stop and "--resume" in stop


def test_another_model_never_shares_the_reference_results_folder():
    assert bench.results_dir("qwen-agent", bench.REFERENCE_MODEL) == bench.RESULTS_DIR / "qwen_agent"
    assert bench.results_dir("qwen-agent", "qwen3:4b") == bench.RESULTS_DIR / "qwen_agent_qwen3-4b"
    assert bench.results_dir("runner", "qwen3:4b") == bench.RESULTS_DIR / "qwen3-4b"
    for odd in ("../../etc", "a/b\\c", "qwen3:4b/.."):
        assert "/" not in bench.model_suffix(odd) and "\\" not in bench.model_suffix(odd)
        assert ".." not in bench.results_folder("qwen-agent", odd).split("_")[-1].split("-")
    with pytest.raises(ValueError):
        bench.model_suffix("::")


def test_two_model_names_never_share_a_folder():
    names = ["qwen3:1.7b", "qwen3-1.7b", "qwen3:4b", "qwen3-4b", "qwen3/4b", "qwen3:4b/", "QWEN3:4b"]
    folders = {bench.results_folder("qwen-agent", name).lower() for name in names}   # Windows ignores case
    assert len(folders) == len(names)
    assert bench.model_suffix("qwen3-4b") == bench.model_suffix("qwen3-4b")          # stable


PARAMETERS = {"agent": "a", "model": "qwen3:4b", "ollama_version": "0.40.22", "temperature": 0,
              "timeout_seconds": 300}


def _saved(folder, summary, runs='{"case": "x"}\n'):
    (folder / "bench_runs.jsonl").write_text(runs, encoding="utf-8")
    if summary is not None:
        (folder / "bench_summary.json").write_text(summary, encoding="utf-8")


def test_resume_accepts_the_same_conditions_or_an_empty_folder(tmp_path):
    bench.check_resume(tmp_path, PARAMETERS)
    _saved(tmp_path, json.dumps(PARAMETERS))
    bench.check_resume(tmp_path, PARAMETERS)


@pytest.mark.parametrize("name, value", [("agent", "b"), ("model", "qwen3-4b"), ("ollama_version", "0.41"),
                                         ("temperature", 1), ("timeout_seconds", 120)])
def test_resume_refuses_runs_made_in_other_conditions(tmp_path, name, value):
    _saved(tmp_path, json.dumps({**PARAMETERS, name: value}))
    with pytest.raises(ValueError, match=name):
        bench.check_resume(tmp_path, PARAMETERS)


@pytest.mark.parametrize("summary", [None, "not json", "[]"])
def test_resume_refuses_runs_without_a_readable_summary(tmp_path, summary):
    _saved(tmp_path, summary)
    with pytest.raises(ValueError):
        bench.check_resume(tmp_path, PARAMETERS)


@pytest.mark.parametrize("agent, model, timeout", [("runner", "qwen3:1.7b", 120), ("qwen-agent", "qwen3:1.7b", 120),
                                                   ("qwen-agent", "qwen3:4b", 300)])
def test_the_committed_results_can_still_be_resumed(agent, model, timeout):
    bench.check_resume(bench.results_dir(agent, model), {
        "agent": bench.AGENTS[agent][1], "model": model, "ollama_version": "0.40.22",
        "temperature": 0, "timeout_seconds": timeout})


def test_the_script_refuses_a_bad_resume_and_keeps_the_saved_runs(tmp_path, monkeypatch):
    from tests.llm import run_bench

    monkeypatch.setattr(bench, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(run_bench, "OLLAMA_MODEL", "qwen3:4b")
    monkeypatch.setattr(run_bench, "ollama_version", lambda: "0.40.22")
    monkeypatch.setattr(bench, "run_case", lambda *a, **k: pytest.fail("must not run"))
    monkeypatch.setattr("sys.argv", ["run_bench", "--resume"])
    folder = bench.results_dir("qwen-agent", "qwen3:4b")
    folder.mkdir()
    _saved(folder, json.dumps({**PARAMETERS, "model": "another"}))
    with pytest.raises(SystemExit, match="cannot resume"):
        run_bench.main()
    assert (folder / "bench_runs.jsonl").read_text(encoding="utf-8") == '{"case": "x"}\n'
