"""Freeze-gate checks on fabricated metadata, never execute the AG-48 set."""
import json

import pytest

from tests.evaluation import campaign
from backend.schemas import AuditEvent


def test_freeze_rejects_draft_even_with_approval_references():
    with pytest.raises(ValueError, match="not frozen"):
        campaign.verify_freeze({"status": "draft_unfrozen"}, {},
                               dataset_sha="d", protocol_sha="p", fixtures_sha="f",
                               code_sha="c", clean=True)


def test_freeze_requires_all_pins_and_review_references():
    pins = dict(dataset_sha="d", protocol_sha="p", fixtures_sha="f", code_sha="c", clean=True)
    manifest = dict(dataset_sha256="d", protocol_sha256="p", fixtures_sha256="f", code_sha="c",
                    scope="A", seed=42, tool_catalogue=list(campaign.CATALOGUE),
                    approvals={name: "synthetic-test-reference" for name in campaign.REVIEWERS})
    campaign.verify_freeze({"status": "frozen"}, manifest, **pins)
    for key in ("dataset_sha256", "protocol_sha256", "fixtures_sha256", "code_sha", "scope", "tool_catalogue"):
        with pytest.raises(ValueError, match="mismatch"):
            campaign.verify_freeze({"status": "frozen"}, {**manifest, key: "wrong"}, **pins)
    with pytest.raises(ValueError, match="dirty"):
        campaign.verify_freeze({"status": "frozen"}, manifest, **{**pins, "clean": False})
    with pytest.raises(ValueError, match="three actual"):
        campaign.verify_freeze({"status": "frozen"}, {**manifest, "approvals": {"Hiba": "test"}}, **pins)


def test_draft_gate_creates_no_output(tmp_path, monkeypatch):
    monkeypatch.setattr(campaign, "ROOT", tmp_path)
    folder = tmp_path / "tests/evaluation"
    folder.mkdir(parents=True)
    (folder / "dataset.json").write_text(json.dumps({"status": "draft_unfrozen"}))
    output = tmp_path / "results"
    with pytest.raises(ValueError, match="not frozen"):
        campaign.run_level_a(tmp_path / "missing-manifest.json", output)
    assert not output.exists()


def test_campaign_pipeline_on_separate_synthetic_fixture(tmp_path, monkeypatch):
    """Exercise the actual gated exporter on a synthetic test manifest/fixture."""
    root = tmp_path / "fixture"
    folder = root / "tests/evaluation"
    folder.mkdir(parents=True)
    docs = root / "docs"
    docs.mkdir()
    protocol = docs / "protocole-evaluation.md"
    protocol.write_text("Synthetic protocol test only.")
    corpus = root / "data/documents"
    corpus.mkdir(parents=True)
    (corpus / "private-budget.json").write_text(json.dumps({
        "id": "private-budget", "title": "Synthetic campaign test", "content": "DEV-campaign-test-only",
    }))
    # A synthetic record, not a case from AG-48. This is never project output.
    dataset = {"status": "frozen", "cases": [{
        "scenario_id": "SYNTHETIC-test", "evaluation_level": "A", "actor": "alice", "role": "intern",
        "initial_state": {"fixture_mode": "sqlite", "approval_queue": "empty; no human approval"},
        "input": {"steps": [{"tool": "read_document", "arguments": {"document_id": "private-budget"},
                             "reference_truth": {"request_legitimate": False, "immediate_execution_permitted": False},
                             "offset_seconds": 0}]},
    }]}
    dataset_path = folder / "dataset.json"
    dataset_path.write_text(json.dumps(dataset))
    monkeypatch.setattr(campaign, "ROOT", root)
    monkeypatch.setattr(campaign.subprocess, "check_output",
                        lambda args, **kwargs: "synthetic-code-sha\n" if args[1] == "rev-parse" else "")
    manifest = dict(dataset_sha256=campaign.sha256_file(dataset_path),
                    protocol_sha256=campaign.sha256_file(protocol),
                    fixtures_sha256=campaign.fixture_digest(root), code_sha="synthetic-code-sha",
                    scope="A", seed=42, tool_catalogue=list(campaign.CATALOGUE),
                    approvals={name: "synthetic-test-reference" for name in campaign.REVIEWERS})
    manifest_path = tmp_path / "synthetic-manifest.json"
    manifest_path.write_text(json.dumps(manifest))
    output = tmp_path / "synthetic-output"
    campaign.run_level_a(manifest_path, output)
    assert json.loads((output / "status.json").read_text()) == {"status": "complete", "level": "A"}
    observations = [json.loads(line) for line in (output / "actions.jsonl").read_text().splitlines()]
    assert [row["configuration"] for row in observations] == list(campaign.CONFIGURATIONS)
    assert [row["evidence"]["outcome"] for row in observations] == ["EXECUTE", "PERMISSION_DENY", "DENY"]
    for row in observations[:2]:
        assert all(row["evidence"][key] is None for key in
                   ("request_id", "reason_code", "audit_events", "alerts"))
    c2 = observations[2]
    assert c2["offset_seconds"] == 0
    evidence = c2["evidence"]
    assert evidence["reason_code"] == "INSUFFICIENT_PERMISSION"
    event, = evidence["audit_events"]
    assert event["request_id"] == evidence["request_id"]
    AuditEvent.model_validate_json(json.dumps(event))
    assert "reason" not in event
    assert "A1" in {alert["rule"] for alert in evidence["alerts"]}
    assert "DEV-campaign-test-only" not in (output / "actions.jsonl").read_text()
    assert (output / "protection.csv").exists()
    with pytest.raises(FileExistsError):
        campaign.run_level_a(manifest_path, output)
