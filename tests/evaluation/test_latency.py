"""Quick checks of the latency script (AG-40), with few repetitions."""
import csv
import json
import subprocess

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


# --- pairs for the comparison table (AG-51) ---

MANIFEST = {key: f"value-{key}" for key in latency.PINNED}


def test_the_pairs_join_the_configurations_repetition_by_repetition(tmp_path):
    pairs = tmp_path / "pairs.json"
    latency.main(["--repetitions", "3", "--output", str(tmp_path / "latency.csv"), "--pairs", str(pairs)])
    saved = json.loads(pairs.read_text(encoding="utf-8"))
    assert saved["status"] == "development_only"
    rows = {(row["pair_id"], row["configuration"]): row for row in saved["rows"]}
    assert len(rows) == len(saved["rows"]) == len(latency.CALLS) * len(latency.CONFIGURATIONS) * 3
    for pair_id in {pair for pair, _ in rows}:
        assert all(rows[(pair_id, c)]["duration_ms"] > 0 for c in latency.CONFIGURATIONS)
    # Same work in the three configurations only for the two authorized reads.
    comparable = {pair.rsplit("-", 1)[0] for (pair, c), row in rows.items()
                  if c == "agentguard" and row["homologous"]}
    assert comparable == {"read_public", "read_restricted_manager"}


def fake_git(monkeypatch, head, status=""):
    def run_git(command, **_):
        return subprocess.CompletedProcess(command, 0, stdout=head if "rev-parse" in command else status)
    monkeypatch.setattr(latency.subprocess, "run", run_git)


def test_the_campaign_identity_comes_from_the_manifest(monkeypatch):
    fake_git(monkeypatch, MANIFEST["code_sha"])
    identity = latency.campaign_identity(MANIFEST, "campaign", "machine")
    assert identity == {**MANIFEST, "campaign_id": "campaign", "machine_id": "machine"}


@pytest.mark.parametrize("head, status, machine, message", [
    ("another-commit", "", "machine", "not the frozen commit"),
    (MANIFEST["code_sha"], " M backend/main.py", "machine", "modified"),
    (MANIFEST["code_sha"], "", "", "machine_id"),
])
def test_a_wrong_campaign_is_refused(monkeypatch, head, status, machine, message):
    fake_git(monkeypatch, head, status)
    with pytest.raises(ValueError, match=message):
        latency.campaign_identity(MANIFEST, "campaign", machine)


def test_campaign_files_must_stay_outside_the_repository(tmp_path):
    with pytest.raises(SystemExit):
        latency.main(["--manifest", str(tmp_path / "manifest.json"), "--pairs", str(tmp_path / "pairs.json")])
