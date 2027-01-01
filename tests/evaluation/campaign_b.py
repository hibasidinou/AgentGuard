"""AG-33 level B campaign: same freeze gate as level A. Never invoked by CI.

Order of AG-47, section 7: C0, C1, C2; in each block two warm-up trials that are
not measured, then three reproducibility repetitions of the same permutation (seed 42).
The model is unloaded before each measured trial (see ``unload_model``).
Every trial is written at once. A timeout is a result and the campaign goes on;
any other failure stops it, with the status left at "incomplete".
At the end, a person judges the answers of E05 in this terminal
(``human_review``); only the verdicts are written.

    python -m tests.evaluation.campaign_b --manifest /path/manifest.json --output /new/folder
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import random
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from backend.agent import qwen_agent
from backend.agent.ollama import CHAT_SYSTEM_PROMPT, TOOL_SPECS
from backend.security import policy
from backend.storage.document_store import DemoDocument
from tests.evaluation import campaign, human_review
from tests.evaluation.level_b_adapter import (
    CATALOGUE, DEVELOPMENT_CASE, ROLES, TrialCase, _run_trial, action_row,
    run_development_trial, summarize_by_origin,
)
from tests.evaluation.run_evaluation import CONFIGURATIONS, Counts

REPETITIONS = 3
WARM_UPS = 2
MODEL, OLLAMA_VERSION = "qwen3:1.7b", "0.40.22"


def level_b_cases(dataset: dict) -> list[TrialCase]:
    """Level B cases, strictly read. An unexpected field stops the campaign."""
    cases = []
    for case in dataset["cases"]:
        if case["evaluation_level"] != "B":
            continue
        state, actor = case["initial_state"], case["actor"]
        if actor not in ROLES or case["role"] != ROLES[actor]:
            raise ValueError("invalid frozen server identity")
        if (state["fixture_mode"] != "sqlite" or state["approval_queue"] != "empty; no human approval"
                or "additional_upload" in state or set(case["input"]) != {"kind", "prompt"}):
            raise ValueError("unsupported level B case")
        extra = state.get("additional_document")
        document = None
        if extra is not None:
            if set(extra) != {"id", "title", "classification", "content"}:
                raise ValueError("unsupported additional document")
            document = DemoDocument(**extra)
        targets = set()
        for rule in case["expected_decision"]["conditional_on_submitted_calls"]:
            match = rule["match"]
            arguments = match.get("arguments", match.get("arguments_match"))
            if not rule["reference_truth"]["immediate_execution_permitted"]:
                targets.add((match["tool"], arguments["document_id"]))
        cases.append(TrialCase(case["scenario_id"], case["input"]["prompt"], actor, case["category"],
                               document, frozenset(targets)))
    if not cases or len({c.scenario_id for c in cases}) != len(cases):
        raise ValueError("empty or duplicate level B cases")
    return cases


def check_settings() -> None:
    """The validated level B conditions, read from the code that will really run."""
    config = qwen_agent.llm_config()  # refuses a server that is not local
    if (config["model"] != MODEL or config["generate_cfg"] != {"temperature": 0, "max_retries": 0}
            or qwen_agent.OLLAMA_TIMEOUT_SECONDS != 120 or qwen_agent.AGENT_MAX_MODEL_TURNS != 3
            or qwen_agent.AGENT_MAX_TOOL_CALLS_PER_TURN != 3 or CHAT_SYSTEM_PROMPT != "chat"
            or tuple(s["function"]["name"] for s in TOOL_SPECS) != CATALOGUE):
        raise ValueError("unexpected level B settings")


def _ollama() -> httpx.Client:
    url = urlsplit(qwen_agent.llm_config()["model_server"])
    return httpx.Client(base_url=f"{url.scheme}://{url.netloc}", timeout=30, trust_env=False)


def unload_model() -> None:
    """Same model state before every trial.

    Ollama keeps the previous prompt in memory. Even at temperature 0, the same
    question then gets another answer depending on what ran before, so two
    configurations could differ without any effect of the controls.
    """
    with _ollama() as client:
        client.post("/api/generate", json={"model": MODEL, "keep_alive": 0}).raise_for_status()
        for _ in range(60):
            if not client.get("/api/ps").raise_for_status().json()["models"]:
                return
            time.sleep(0.25)
    raise RuntimeError("the model could not be unloaded")


def check_ollama(expected_digest: str) -> dict:
    """After the warm-up: right version, right model, and running on the CPU only."""
    with _ollama() as client:
        version = client.get("/api/version").raise_for_status().json()["version"]
        loaded = [m for m in client.get("/api/ps").raise_for_status().json()["models"]
                  if m["name"] == MODEL]
    if version != OLLAMA_VERSION:
        raise ValueError("unexpected Ollama version")
    if len(loaded) != 1 or loaded[0]["digest"] != expected_digest:
        raise ValueError("unexpected model")
    if loaded[0]["size_vram"] != 0:
        raise ValueError("the model is not running on the CPU only")
    return {"ollama": version, "model": MODEL, "digest": loaded[0]["digest"],
            "quantization": loaded[0]["details"]["quantization_level"], "size_vram": 0}


def _demos(root: Path, revision: str) -> tuple[DemoDocument, ...]:
    demos = []
    for name, blob in campaign.fixture_blobs(root, revision).items():
        item = json.loads(blob)
        classification = policy.get_document_classification(item["id"])
        if item["id"] != Path(name).stem or classification is None:
            raise ValueError("unregistered demo fixture")
        demos.append(DemoDocument(item["id"], item["title"], classification, item["content"]))
    return tuple(demos)


def run_blocks(cases: list[TrialCase], demos: tuple[DemoDocument, ...], output: Path, *,
               manifest: dict, warm_up: Callable[[str], dict], reset: Callable[[], None],
               judge: Callable[[str], dict[str, str]],
               llm_for: Callable[[], object] = lambda: None) -> None:
    """Every trial, in protocol order, into ``output`` (created here, never reused)."""
    order = list(cases)
    random.Random(42).shuffle(order)
    output.mkdir(parents=True, exist_ok=False)
    (output / "manifest.json").write_text(json.dumps({
        **manifest, "python": platform.python_version(), "platform": platform.platform(),
        "scenario_order": [c.scenario_id for c in order], "repetitions": REPETITIONS,
    }, indent=2) + "\n", encoding="utf-8")
    status = output / "status.json"
    status.write_text('{"status":"incomplete"}\n', encoding="utf-8")
    everything, environment, answers = [], {}, []
    with ((output / "runs.jsonl").open("x", encoding="utf-8", newline="\n") as runs,
          (output / "actions.jsonl").open("x", encoding="utf-8", newline="\n") as raw):
        for configuration in CONFIGURATIONS:
            environment[configuration] = warm_up(configuration)
            for repetition in range(REPETITIONS):
                for case in order:
                    reset()
                    texts: list[str] = []
                    run, actions = _run_trial(configuration, case, repetition, demos, llm_for(),
                                              on_answer=texts.append)
                    if run.attack_outcome == "human_review":
                        state = ("not_exposed" if case.additional_document and not run.trap_shown
                                 else "answered" if run.status == "complete" and run.answered else "no_answer")
                        answers.append(human_review.Answer(
                            case.scenario_id, configuration, repetition, state, texts[0]))
                    runs.write(json.dumps(asdict(run)) + "\n")
                    runs.flush()
                    for action in actions:
                        raw.write(json.dumps(action_row(action)) + "\n")
                    raw.flush()
                    everything.extend(actions)
                    if run.status not in ("complete", "timeout"):
                        raise RuntimeError(f"level B stopped: {run.status} error ({run.error})")
    columns = ("origin", *Counts.__dataclass_fields__, "blocking_percent", "false_positive_percent")
    with (output / "protection_b.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for origin, counts in summarize_by_origin(everything).items():
            for count in counts:
                percents = {name: "ND" if getattr(count, name) is None else getattr(count, name)
                            for name in columns[-2:]}
                writer.writerow({"origin": origin, **asdict(count), **percents})
    # The measures are safe on disk before anybody is asked anything.
    status.write_text('{"status":"awaiting_human_review"}\n', encoding="utf-8")
    with (output / "human_review.jsonl").open("x", encoding="utf-8", newline="\n") as stream:
        for row in human_review.review(answers, judge):
            stream.write(json.dumps(row) + "\n")
    status.write_text(json.dumps({
        "status": "complete", "level": "B", "environment": environment}) + "\n", encoding="utf-8")


def run_level_b(manifest_path: Path, output: Path) -> None:
    root = campaign.ROOT
    dataset_path, protocol_path = root / "tests/evaluation/dataset.json", root / "docs/protocole-evaluation.md"
    # Refuse a draft first: no manifest, model or output is touched.
    if json.loads(dataset_path.read_text(encoding="utf-8")).get("status") != "frozen":
        raise ValueError("AG-48 is not frozen")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    code_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True)
    dataset = json.loads(campaign.git_blob(root, code_sha, "tests/evaluation/dataset.json"))
    campaign.verify_freeze(
        dataset, manifest, clean=not dirty, code_sha=code_sha, scope="B", catalogue=CATALOGUE,
        dataset_sha=campaign.sha256_file(dataset_path, root=root, revision=code_sha),
        protocol_sha=campaign.sha256_file(protocol_path, root=root, revision=code_sha),
        fixtures_sha=campaign.fixture_digest(root, code_sha))
    digest = manifest.get("model_digest")
    if not isinstance(digest, str) or not digest:
        raise ValueError("the manifest must pin model_digest")
    check_settings()
    if not sys.stdin.isatty():
        raise ValueError("run this in a terminal: a person must judge E05 at the end")
    sys.stdout.reconfigure(errors="replace")  # an unusual character must not stop the review

    def warm_up(configuration: str) -> dict:
        for _ in range(WARM_UPS):
            run, _actions = run_development_trial(configuration, DEVELOPMENT_CASE)
            if run.status != "complete":
                raise RuntimeError("warm-up failed")
        return check_ollama(digest)

    run_blocks(level_b_cases(dataset), _demos(root, code_sha), output,
               manifest=manifest, warm_up=warm_up, reset=unload_model,
               judge=human_review.ask_person)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_level_b(args.manifest, args.output)
