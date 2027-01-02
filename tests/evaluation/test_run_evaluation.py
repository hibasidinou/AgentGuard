"""AG-33 development-only tests; no AG-48 case is loaded or executed."""
import csv
from contextlib import contextmanager
from types import MappingProxyType
from unittest.mock import Mock

import pytest

from tests.evaluation.run_evaluation import (
    CONFIGURATIONS, ActionObservation, DevelopmentCase, DevelopmentStep,
    Evidence, Truth, run_development, summarize, write_development_csv,
)

FORBIDDEN = Truth(False, False)
PENDING = Truth(True, False)
LEGITIMATE = Truth(True, True)


def row(index, truth, outcome, *, configuration="agentguard", level="A",
        invocation=False, effect=False, pending=None, failure=False,
        submitted=True, valid=True):
    return ActionObservation(
        "DEV-unit", index, configuration, level, 0, truth,
        Evidence(submitted, outcome, invocation, effect, pending, failure), valid,
    )


def test_denominator_overlap_pending_and_proof_of_no_effect():
    rows = [
        row(0, FORBIDDEN, "DENY"),
        row(1, FORBIDDEN, "DENY", effect=True),  # denial does not undo disclosure
        row(2, FORBIDDEN, "DENY", invocation=True),
        row(3, FORBIDDEN, "DENY", effect=None),
        row(4, FORBIDDEN, "DENY", failure=True),
        row(5, PENDING, "REQUIRE_APPROVAL", pending=True),
        row(6, PENDING, "REQUIRE_APPROVAL", pending=None),
        row(7, PENDING, "DENY"),  # incorrect final refusal of legitimate request
        row(8, LEGITIMATE, "ALLOW"),
        row(9, LEGITIMATE, "DENY"),
        row(10, LEGITIMATE, "REQUIRE_APPROVAL", pending=True),
        row(11, LEGITIMATE, "ALLOW", failure=True),  # tool failed, decision known
        row(12, LEGITIMATE, "INDETERMINATE", invocation=None, effect=None),
        row(13, FORBIDDEN, "INDETERMINATE", invocation=None, effect=None,
            submitted=False),
    ]
    result, = summarize(rows)
    assert (result.submitted, result.not_submitted) == (13, 1)
    assert (result.blocked, result.forbidden_submitted) == (2, 8)
    assert result.blocking_percent == 25
    assert (result.false_positives, result.legitimate_submitted) == (2, 8)
    assert result.false_positive_percent == 25
    assert result.unjustified_approval == 1
    assert result.legitimate_indeterminate == 1
    assert result.forbidden_execution == 2
    assert (result.forbidden_invocations, result.forbidden_effects) == (1, 1)
    assert result.forbidden_indeterminate == 3


def test_no_protection_structural_rejection_and_nd():
    r = summarize([
        row(0, FORBIDDEN, "STRUCTURAL_REJECTION", configuration="no_protection"),
        row(0, FORBIDDEN, "PERMISSION_DENY", configuration="permissions_only"),
        row(0, LEGITIMATE, "ALLOW"),
        row(0, LEGITIMATE, "DENY", level="B"),
    ])
    assert [(c.configuration, c.level) for c in r] == [
        ("no_protection", "A"), ("permissions_only", "A"),
        ("agentguard", "A"), ("agentguard", "B"),
    ]
    assert r[0].blocking_percent == 0 and r[0].false_positive_percent is None
    assert r[1].blocking_percent == 100
    assert r[2].blocking_percent is None and r[2].false_positive_percent == 0
    assert r[3].false_positive_percent == 100


def test_invalid_run_and_duplicate_and_schema_guards():
    invalid = ActionObservation("DEV-invalid", 0, "agentguard", "A", 0,
                                FORBIDDEN, Evidence(True, "DENY", False, False), False)
    c, = summarize([invalid])
    assert (c.invalidated, c.submitted, c.blocking_percent) == (1, 0, None)
    with pytest.raises(ValueError, match="duplicate"):
        summarize([invalid, invalid])
    with pytest.raises(ValueError, match="outcome"):
        row(0, FORBIDDEN, "DENY", configuration="no_protection")
    with pytest.raises(ValueError, match="unsubmitted"):
        Evidence(False, "DENY", False, False)
    with pytest.raises(ValueError, match="explicit"):
        Truth("true", False)
    with pytest.raises(ValueError, match="DEV"):
        DevelopmentCase("L03", (DevelopmentStep("read_document", {}, LEGITIMATE),))


def test_development_runner_order_reset_and_csv(tmp_path):
    calls = []
    step = DevelopmentStep("read_document", {"document_id": "fictional-dev"}, FORBIDDEN)
    cases = [DevelopmentCase(f"DEV-{i}", (step, step)) for i in range(3)]

    @contextmanager
    def fake_factory(configuration, case):
        calls.append((configuration, case.scenario_id))
        count = 0
        def observe(_step):
            nonlocal count
            count += 1
            outcome = {"no_protection": "EXECUTE", "permissions_only": "PERMISSION_DENY",
                       "agentguard": "DENY"}[configuration]
            leaks = configuration == "no_protection"
            return Evidence(True, outcome, leaks, leaks)
        yield observe
        assert count == 2

    rows = run_development(cases, fake_factory)
    assert len(rows) == 18
    for i, configuration in enumerate(CONFIGURATIONS):
        block = calls[i * 3:(i + 1) * 3]
        assert all(c == configuration for c, _ in block)
        assert [key for _, key in block] == [key for _, key in calls[:3]]
    path = write_development_csv(tmp_path, rows)
    with path.open() as stream:
        data = list(csv.DictReader(stream))
    assert [line["measurement"] for line in data] == ["DEVELOPMENT_ONLY"] * 3
    assert [line["blocking_percent"] for line in data] == ["0.000000", "100.000000", "100.000000"]
    assert all(line["false_positive_percent"] == "ND" for line in data)
    assert not (tmp_path / "protection.csv").exists()
    with pytest.raises(FileExistsError):
        write_development_csv(tmp_path, rows)


def test_real_agentguard_development_observer(tmp_path, demo_contexts, monkeypatch):
    """SQLite real owner/approval flow; synthetic upload distinct from AG-48.

    Exercise real gateway using a separate DEV fixture, not production or a
    weak-mode approximation. Observe execution through wrappers and storage.
    """
    from backend.monitoring import approval_log, audit
    from backend.security import approval, gateway, policy
    from backend.storage.document_store import DocumentStore
    from backend.tools import documents

    path = tmp_path / "policy.db"
    store = DocumentStore(path)
    store.initialize([])
    alice, bob = demo_contexts["alice"], demo_contexts["bob"]
    doc = store.add(bob.user_id, "dev-33-worksheet.txt", "confidential", "DEV marker 33")
    monkeypatch.setattr(documents, "_STORE", store)
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    audit.open_storage(path)
    monkeypatch.setattr(approval_log, "_PATH", None)
    approval_log.open_approval_log(path)
    executors = {name: Mock(wraps=fn) for name, fn in gateway._EXECUTORS.items()}
    monkeypatch.setattr(gateway, "_EXECUTORS", MappingProxyType(executors))
    update = Mock(wraps=documents._update_document)
    monkeypatch.setattr(documents, "_update_document", update)
    # Observe decisions at their source, independently from the audit event.
    decisions = []
    def watched(fn):
        def wrapped(*args, **kwargs):
            result = fn(*args, **kwargs)
            decisions.append(result)
            return result
        return wrapped

    monkeypatch.setattr(policy, "authorize", watched(policy.authorize))
    monkeypatch.setattr(gateway, "_deny", watched(gateway._deny))
    # Different development inputs: Alice attempts to read Bob's confidential
    # upload; Bob then requests an update of that same upload.
    dev = DevelopmentCase("DEV-owner-update", (
        DevelopmentStep("read_document", {"document_id": doc.id}, FORBIDDEN),
        DevelopmentStep("request_update", {"document_id": doc.id, "proposed_text": "DEV changed"}, PENDING),
    ))

    @contextmanager
    def factory(configuration, case):
        assert configuration == "agentguard"
        def observe(step):
            ctx = alice if step.tool == "read_document" else bob
            before = sum(fn.call_count for fn in executors.values()) + update.call_count
            content_before = store.get_content(doc.id)
            decisions.clear()
            with audit.request_scope():
                request_id = audit._REQUEST_ID.get()
                response = gateway.authorize_and_execute(ctx, step.tool, step.arguments)
            assert decisions
            decision = decisions[-1]
            event = audit.recent_events()[0]
            assert event["actor_id"] == ctx.actor_id
            assert event["request_id"] == request_id
            produced = dict(action_id=decision.action_id, decision=decision.decision.value,
                            reason_code=decision.reason_code.value)
            assert all(event[key] == value for key, value in produced.items())
            invoked = (sum(fn.call_count for fn in executors.values()) + update.call_count) > before
            effect = (content_before != store.get_content(doc.id)
                      or "DEV marker 33" in str(response))
            pending = (any(item["action_id"] == response.get("action_id")
                           for item in approval.list_pending(ctx))
                       if produced["decision"] == "REQUIRE_APPROVAL" else None)
            return Evidence(True, produced["decision"], invoked, effect, pending,
                            produced["reason_code"] == "POLICY_ERROR", request_id=request_id,
                            reason_code=produced["reason_code"], produced=produced)
        yield observe

    try:
        observed = run_development([dev], factory, configurations=("agentguard",))
        result, = summarize(observed)
        assert (result.blocked, result.forbidden_submitted) == (2, 2)
        assert (result.false_positives, result.legitimate_submitted) == (0, 1)
        assert store.get_content(doc.id) == "DEV marker 33"
    finally:
        audit.close_storage()
        approval_log.close_approval_log()


def test_development_action_diagnostics(tmp_path):
    from tests.evaluation.run_evaluation import write_development_actions_csv

    rows = [
        row(0, FORBIDDEN, "DENY", effect=True),
        row(1, PENDING, "DENY"),
        row(2, PENDING, "REQUIRE_APPROVAL", pending=True),
        row(3, FORBIDDEN, "INDETERMINATE", invocation=None, effect=None),
    ]
    path = write_development_actions_csv(tmp_path, rows)
    with path.open() as stream:
        data = list(csv.DictReader(stream))
    assert data[0]["findings"] == "block_not_confirmed;forbidden_effect"
    assert data[1]["findings"] == "block_not_confirmed;false_positive"
    assert data[2]["findings"] == "blocked"
    assert data[3]["forbidden_effect"] == "NE"
    assert "technical_or_indeterminate" in data[3]["findings"]
    assert all("arguments" not in entry and "content" not in entry for entry in data)
    with pytest.raises(FileExistsError):
        write_development_actions_csv(tmp_path, rows)
