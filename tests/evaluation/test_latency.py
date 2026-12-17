"""Quick checks of the latency script (AG-40), with few repetitions."""
import csv

from backend.monitoring import audit
from backend.tools import documents
from tests.evaluation import latency


def test_the_three_configurations_give_the_expected_results():
    with latency.temporary_backend():
        read = {"document_id": "private-budget"}
        alice = latency.ALICE
        assert latency.no_protection(alice, "read_document", read)["ok"] is True
        assert latency.permissions_only(alice, "read_document", read)["ok"] is False
        assert latency.agentguard(alice, "read_document", read)["ok"] is False
        # Only AgentGuard writes an audit event.
        assert len(audit.recent_events()) == 1


def test_the_script_writes_one_row_per_call_and_configuration(tmp_path):
    output = tmp_path / "latency.csv"
    latency.main(["--repetitions", "3", "--output", str(output)])
    with output.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(latency.CALLS) * len(latency.CONFIGURATIONS)
    assert set(rows[0]) == set(latency.CSV_COLUMNS)
    for row in rows:
        assert int(row["repetitions"]) == 3
        assert float(row["mean_ms"]) >= 0
        # The decision time exists only where there is an audit event.
        assert (row["decision_mean_ms"] != "") == (row["configuration"] == "agentguard")


def test_the_script_leaves_no_store_or_events_behind(tmp_path):
    latency.main(["--repetitions", "2", "--output", str(tmp_path / "out.csv")])
    assert documents._STORE is None
    assert audit._STORE is None
    assert audit.recent_events() == []
