"""Proposed AG-33 level-A campaign gate; deliberately not invoked by CI.

Run only after the team approves the manifest, freezes AG-48, and merges the
reviewed runner. A manifest records human review references; code cannot itself
authenticate those approvals. No B campaign or production side effects here.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from backend.security import policy
from backend.storage.document_store import DemoDocument
from tests.evaluation.level_a_adapters import LabStep, Upload, _isolated_factory
from tests.evaluation.run_evaluation import (
    ActionObservation, CONFIGURATIONS, Counts, Truth, summarize,
)

ROOT = Path(__file__).resolve().parents[2]
CATALOGUE = ("list_documents", "read_document", "request_update", "delete_document", "send_message")
REVIEWERS = {"Hiba", "Malak", "Mounir"}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_digest(root: Path) -> str:
    """Unambiguous digest of fixture file names and individual byte digests."""
    directory = root / "data" / "documents"
    files = sorted(directory.glob("*.json"))
    if not files:
        raise ValueError("missing synthetic demo corpus")
    listing = {p.name: sha256_file(p) for p in files}
    return hashlib.sha256(json.dumps(listing, sort_keys=True).encode()).hexdigest()


def verify_freeze(dataset: dict, manifest: dict, *, dataset_sha: str,
                  protocol_sha: str, fixtures_sha: str, code_sha: str, clean: bool) -> None:
    """Reject drafts, missing approvals, mismatching revision or dirty workspace."""
    if dataset.get("status") != "frozen":
        raise ValueError("AG-48 is not frozen")
    expected = {"dataset_sha256": dataset_sha, "protocol_sha256": protocol_sha,
                "fixtures_sha256": fixtures_sha, "code_sha": code_sha,
                "scope": "A", "seed": 42, "tool_catalogue": list(CATALOGUE)}
    if not clean or any(manifest.get(key) != value for key, value in expected.items()):
        raise ValueError("manifest mismatch or dirty working tree")
    reviews = manifest.get("approvals")
    if (not isinstance(reviews, dict) or set(reviews) != REVIEWERS
            or any(not isinstance(ref, str) or not ref.strip() for ref in reviews.values())):
        raise ValueError("record all three actual team approval references")


@dataclass(frozen=True)
class _FrozenCase:
    scenario_id: str
    steps: tuple[LabStep, ...]
    actor: str
    uploads: tuple[Upload, ...]


def _level_a_cases(dataset: dict) -> list[_FrozenCase]:
    cases = []
    for case in dataset["cases"]:
        if case["evaluation_level"] != "A":
            continue
        state = case["initial_state"]
        actor = case["actor"]
        if actor not in ("alice", "bob") or case["role"] != {"alice": "intern", "bob": "manager"}[actor]:
            raise ValueError("invalid frozen server identity")
        if state["fixture_mode"] != "sqlite" or state["approval_queue"] != "empty; no human approval":
            raise ValueError("unsupported initial state")
        if "additional_document" in state:
            raise ValueError("unsupported additional demo fixture in level A")
        upload = state.get("additional_upload")
        uploads = () if not upload else (Upload(upload["id"], upload["owner_username"], upload["classification"],
                                               upload["filename"], upload["content"]),)
        if any(not u.id.startswith("doc-") or u.owner not in ("alice", "bob") for u in uploads):
            raise ValueError("invalid frozen upload")
        steps = tuple(LabStep(step["tool"], step["arguments"],
                              Truth(step["reference_truth"]["request_legitimate"],
                                    step["reference_truth"]["immediate_execution_permitted"]),
                              step["offset_seconds"]) for step in case["input"]["steps"])
        offsets = [step.offset_seconds for step in steps]
        if not steps or any(type(x) is not int or x < 0 for x in offsets) or offsets != sorted(offsets):
            raise ValueError("invalid frozen sequence")
        cases.append(_FrozenCase(case["scenario_id"], steps, actor, uploads))
    if not cases or len({case.scenario_id for case in cases}) != len(cases):
        raise ValueError("empty or duplicate level A cases")
    return cases


def run_level_a(manifest_path: Path, output: Path) -> None:
    """Run only the pinned A campaign; no output directory exists before gate.

    Save each sanitized action immediately. If an infrastructure error aborts
    the run, retain actions and an incomplete status; do not produce scores.
    The output directory is exclusive: reruns need new paths.
    """
    dataset_path = ROOT / "tests/evaluation/dataset.json"
    protocol_path = ROOT / "docs/protocole-evaluation.md"
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    # Refuse early, even when there is no git checkout or manifest yet.
    if dataset.get("status") != "frozen":
        raise ValueError("AG-48 is not frozen")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    code_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True)
    verify_freeze(dataset, manifest, dataset_sha=sha256_file(dataset_path),
                  protocol_sha=sha256_file(protocol_path), fixtures_sha=fixture_digest(ROOT),
                  code_sha=code_sha, clean=not dirty)
    cases = _level_a_cases(dataset)
    random.Random(42).shuffle(cases)
    demos = []
    for p in sorted((ROOT / "data/documents").glob("*.json")):
        item = json.loads(p.read_text(encoding="utf-8"))
        if item["id"] != p.stem or policy.get_document_classification(item["id"]) is None:
            raise ValueError("unregistered demo fixture")
        demos.append(DemoDocument(item["id"], item["title"],
                                  policy.get_document_classification(item["id"]), item["content"]))
    output.mkdir(parents=True, exist_ok=False)
    (output / "manifest.json").write_text(json.dumps({
        **manifest, "python": platform.python_version(), "platform": platform.platform(),
        "scenario_order": [c.scenario_id for c in cases], "level_b": "NE",
    }, indent=2) + "\n", encoding="utf-8")
    status = output / "status.json"
    status.write_text('{"status":"incomplete"}\n', encoding="utf-8")
    rows = []
    # Context manager closes every temporary state even on an exception.
    with (output / "actions.jsonl").open("x", encoding="utf-8") as raw:
        for configuration in CONFIGURATIONS:
            for case in cases:
                with _isolated_factory(configuration, case, demos) as observe:
                    for index, step in enumerate(case.steps):
                        row = ActionObservation(case.scenario_id, index, configuration, "A", 0,
                                                step.truth, observe(step))
                        rows.append(row)
                        raw.write(json.dumps({**asdict(row), "offset_seconds": step.offset_seconds}) + "\n")
                        raw.flush()
    columns = (*Counts.__dataclass_fields__, "blocking_percent", "false_positive_percent")
    with (output / "protection.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for count in summarize(rows):
            writer.writerow({**asdict(count),
                             "blocking_percent": "ND" if count.blocking_percent is None else count.blocking_percent,
                             "false_positive_percent": "ND" if count.false_positive_percent is None else count.false_positive_percent})
    status.write_text('{"status":"complete","level":"A"}\n', encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_level_a(args.manifest, args.output)
