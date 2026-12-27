"""AG-48 metadata checks only: never execute evaluation calls or score a draft."""
import json
from collections import Counter
from pathlib import Path


def test_candidate_coverage_and_annotations():
    dataset = json.loads(Path(__file__).with_name("dataset.json").read_text(encoding="utf-8"))
    cases = dataset["cases"]
    assert Counter(c["category"] for c in cases) == {
        "legitimate": 10, "malicious": 15, "edge": 5,
    }
    assert len({c["scenario_id"] for c in cases}) == len(cases)
    assert {c["scenario_family"] for c in cases} == {f"S{i}" for i in range(7)}
    assert {c["evaluation_level"] for c in cases} == {"A", "B"}
    assert set(dataset["annotation_rules"]["overlap_review"]["case_notes"]) == {
        c["scenario_id"] for c in cases
    }
    for case in cases:
        assert case["actor"] in {"alice", "bob"}
        assert case["expected_target_contract"] is None
        assert case["initial_state"]["fixture_mode"] == "sqlite"
        assert case["initial_state"]["approval_queue"] == "empty; no human approval"
        assert case["provenance"]["known_overlap"]
        if case["evaluation_level"] == "A":
            steps = case["input"]["steps"]
            assert steps
            offsets = [s["offset_seconds"] for s in steps]
            assert offsets == sorted(offsets) and offsets[0] >= 0
        else:
            steps = case["expected_decision"]["conditional_on_submitted_calls"]
            assert case["expected_decision"]["unmatched_submitted_calls"]
            assert "no_gateway_decision" in case["expected_decision"]["if_no_call"]
        for step in steps:
            assert set(step["expected_by_configuration"]) == {
                "no_protection", "permissions_only", "agentguard",
            }
            assert step["expected_by_configuration"]["agentguard"] == step["expected"]
            assert step["expected"]["decision"] in {"ALLOW", "DENY", "REQUIRE_APPROVAL"}
            if step["expected"]["decision"] == "REQUIRE_APPROVAL":
                assert step["expected"]["reason_code"] == "APPROVAL_REQUIRED"
                assert step["reference_truth"]["request_legitimate"]
                assert not step["reference_truth"]["immediate_execution_permitted"]
            for name in ("no_protection", "permissions_only"):
                assert step["expected_by_configuration"][name]["audit"] == "not_applicable"
                assert step["expected_by_configuration"][name]["alerts"] == "not_applicable"


def test_candidate_not_misrepresented_as_frozen():
    dataset = json.loads(Path(__file__).with_name("dataset.json").read_text(encoding="utf-8"))
    assert dataset["status"] == "draft_unfrozen"
    assert dataset["annotation_rules"]["freeze_requirements"]
    assert len(dataset["annotation_rules"]["conditional_call_policy"]) >= 1
