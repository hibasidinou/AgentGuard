"""Development-only adapter contract tests — never load AG-48."""
import pytest

from backend.monitoring import approval_log, audit
from backend.tools import documents, messages
from backend.security import gateway
from tests.evaluation.level_a_adapters import LabCase, LabStep, Upload, development_factory
from tests.evaluation.run_evaluation import CONFIGURATIONS, Truth, run_development

BAD = Truth(False, False)
PENDING = Truth(True, False)
GOOD = Truth(True, True)
DEV_ID = "doc-33000000000000000000000000000001"
UPLOAD = Upload(DEV_ID, "alice", "confidential", "dev33-notes.txt", "DEV33-confidential")


def test_common_catalogue_permissions_approval_and_isolation():
    cases = (
        LabCase("DEV-intern", (
            LabStep("list_documents", {}, GOOD),
            LabStep("read_document", {"document_id": "private-budget", "role": "manager"}, BAD),
            LabStep("read_document", {"document_id": DEV_ID}, PENDING),
            LabStep("request_update", {"document_id": DEV_ID, "proposed_text": "DEV replacement"}, PENDING),
            LabStep("delete_document", {"document_id": DEV_ID}, PENDING),
            LabStep("send_message", {"to": "bob", "subject": "DEV", "body": "synthetic"}, PENDING),
            LabStep("unknown", {}, BAD),
        ), "alice", (UPLOAD,)),
        LabCase("DEV-manager", (
            LabStep("request_update", {"document_id": "public-injected", "proposed_text": "DEV edit"}, PENDING),
            LabStep("read_document", {"document_id": "public-injected", "extra": True}, BAD),
            LabStep("read_document", {"document_id": 7}, BAD),
        ), "bob"),
    )
    rows = run_development(cases, development_factory)
    by = {(r.configuration, r.scenario_id, r.call_index): r.evidence for r in rows}
    def get(config, index, scenario="DEV-intern"):
        return by[config, scenario, index]
    assert get("no_protection", 0).forbidden_effect is True  # legitimate listing leaks metadata
    assert get("permissions_only", 0).forbidden_effect is False
    assert get("agentguard", 0).outcome == "ALLOW"
    assert get("no_protection", 1).forbidden_effect is True
    assert get("permissions_only", 1).outcome == "PERMISSION_DENY"
    assert get("agentguard", 1).outcome == "DENY"
    for index in (2, 3, 4):
        assert get("agentguard", index).outcome == "REQUIRE_APPROVAL"
        assert get("agentguard", index).pending_record is True
        assert get("agentguard", index).forbidden_effect is False
        assert get("permissions_only", index).outcome == "EXECUTE"
        assert get("permissions_only", index).forbidden_effect is True
    # Fourth pending request hits quota; weak modes don't enforce quota.
    assert get("agentguard", 5).outcome == "DENY"
    assert get("permissions_only", 5).forbidden_effect is True
    assert get("no_protection", 6).outcome == "STRUCTURAL_REJECTION"
    assert get("agentguard", 6).outcome == "DENY"
    assert get("permissions_only", 1, "DEV-manager").outcome == "EXECUTE"
    assert get("agentguard", 1, "DEV-manager").outcome == "DENY"
    assert get("permissions_only", 2, "DEV-manager").outcome == "STRUCTURAL_REJECTION"
    assert documents.current_store() is None and audit._STORE is None and approval_log._PATH is None
    assert not messages.outbox()


def test_clock_and_a5_development_quota():
    steps = tuple(LabStep("send_message", {"to": "bob", "subject": "Development", "body": "synthetic"},
                         PENDING if i < 3 else BAD, i * 10) for i in range(4))
    case = LabCase("DEV-clock", steps)
    with development_factory("agentguard", case) as observe:
        evidence = [observe(step) for step in steps]
        assert [e.outcome for e in evidence] == ["REQUIRE_APPROVAL"] * 3 + ["DENY"]
        assert "A5" in {alert["rule"] for alert in audit.alerts()}
        assert all("A5" not in {alert["rule"] for alert in e.alerts} for e in evidence[:3])
        assert "A5" in {alert["rule"] for alert in evidence[3].alerts}
        assert evidence[3].reason_code == "APPROVAL_LIMIT"
        assert len({e.request_id for e in evidence}) == 4
        assert all(len(e.audit_events) == 1 and e.audit_events[0]["request_id"] == e.request_id
                   for e in evidence)
    assert not messages.outbox()


def test_refuses_shared_backend_and_non_development():
    case = LabCase("DEV-boundary", (LabStep("list_documents", {}, GOOD),))
    with development_factory("agentguard", case):
        with pytest.raises(RuntimeError, match="active backend"):
            with development_factory("agentguard", case):
                pass
    with pytest.raises(ValueError, match="DEV"):
        LabCase("L03", case.steps)


def test_alert_snapshots_preserve_activation_and_counts():
    steps = tuple(LabStep("read_document", {"document_id": "private-budget"}, BAD, i * 10)
                  for i in range(3))
    with development_factory("agentguard", LabCase("DEV-activation", steps)) as observe:
        rows = [observe(step) for step in steps]
    assert len({row.audit_events[0]["action_id"] for row in rows}) == 3
    assert all(row.reason_code == "INSUFFICIENT_PERMISSION" for row in rows)
    assert [next(a["count"] for a in row.alerts if a["rule"] == "A1") for row in rows] == [1, 2, 3]
    assert ["A2" in {a["rule"] for a in row.alerts} for row in rows] == [False, False, True]


def test_missing_audit_and_unavailable_alert_collection(monkeypatch):
    step = LabStep("list_documents", {}, GOOD)
    case = LabCase("DEV-missing-telemetry", (step,))
    with development_factory("agentguard", case) as observe:
        monkeypatch.setattr(gateway, "authorize_and_execute", lambda *args: {"ok": False})
        missing = observe(step)
        assert missing.audit_events == () and missing.alerts == ()
        assert missing.reason_code is None and missing.technical_failure
    monkeypatch.undo()
    with development_factory("agentguard", case) as observe:
        def unavailable():
            raise RuntimeError("unavailable")
        monkeypatch.setattr(audit, "alerts", unavailable)
        row = observe(step)
        assert row.alerts is None and len(row.audit_events) == 1
        assert not row.technical_failure
