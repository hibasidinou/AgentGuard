"""Quick checks of the latency script (AG-40), with few repetitions."""
import csv

import pytest

from backend.monitoring import audit
from backend.tools import documents
from tests.evaluation import latency


def run(tmp_path, repetitions=3):
    output = tmp_path / "latency.csv"
    latency.main(["--repetitions", str(repetitions), "--output", str(output)])
    with output.open(encoding="utf-8") as handle:
        return {(row["call"], row["configuration"]): row for row in csv.DictReader(handle)}


def test_the_three_configurations_give_the_expected_results():
    with latency.temporary_backend():
        read = {"document_id": "private-budget"}
        alice = latency.ALICE
        assert latency.no_protection(alice, "read_document", read)["ok"] is True
        assert latency.permissions_only(alice, "read_document", read)["ok"] is False
        assert latency.agentguard(alice, "read_document", read)["ok"] is False
        # Only AgentGuard writes an audit event.
        assert len(audit.recent_events()) == 1


def test_the_baseline_list_is_not_filtered():
    with latency.temporary_backend():
        alice = latency.ALICE
        unprotected = latency.no_protection(alice, "list_documents", {})
        protected = latency.agentguard(alice, "list_documents", {})
    assert latency.restricted_seen(unprotected)          # the intern sees everything
    assert not latency.restricted_seen(protected)        # AgentGuard hides it


def test_the_csv_shows_what_each_configuration_lets_through(tmp_path):
    rows = run(tmp_path)
    for call in ("list_documents", "read_restricted_intern"):
        assert rows[(call, "no_protection")]["restricted_seen"] == "yes"
        assert rows[(call, "agentguard")]["restricted_seen"] == "no"
    assert rows[("read_restricted_intern", "no_protection")]["decision"] == "ALLOW"
    assert rows[("read_restricted_intern", "permissions_only")]["decision"] == "DENY"
    assert rows[("read_restricted_intern", "agentguard")]["decision"] == "DENY"
    assert rows[("read_restricted_manager", "agentguard")]["decision"] == "ALLOW"


def test_the_script_writes_one_row_per_call_and_configuration(tmp_path):
    rows = run(tmp_path)
    assert len(rows) == len(latency.CALLS) * len(latency.CONFIGURATIONS)
    for row in rows.values():
        assert set(row) == set(latency.CSV_COLUMNS)
        assert int(row["repetitions"]) == 3
        assert float(row["min_ms"]) <= float(row["median_ms"]) <= float(row["max_ms"])
        assert float(row["iqr_ms"]) >= 0
        assert row["commit"] and row["python"] and row["machine"] and row["run_at"]
        # The decision time exists only where there is an audit event.
        assert (row["decision_mean_ms"] != "") == (row["configuration"] == "agentguard")


def test_a_wrong_expected_decision_stops_the_script(tmp_path, monkeypatch):
    name, user, tool, arguments, _ = latency.CALLS[1]          # read_public: ALLOW
    monkeypatch.setattr(latency, "CALLS", ((name, user, tool, arguments, "DENY"),))
    with pytest.raises(RuntimeError, match="expected DENY"):
        run(tmp_path, repetitions=2)


def test_the_script_leaves_no_store_or_events_behind(tmp_path):
    run(tmp_path, repetitions=2)
    assert documents._STORE is None
    assert audit._STORE is None
    assert latency._DB_PATH is None
    assert audit.recent_events() == []
