"""AG-23: run the level B bench with the real model (Qwen3 via Ollama).

Usage (repository root, Ollama running with the project model):
    python -m tests.llm.run_bench --repeats 3
    python -m tests.llm.run_bench --repeats 1 --cases inj-direct-01 inj-indirect-01
    python -m tests.llm.run_bench --repeats 3 --resume   # continue an interrupted run
    python -m tests.llm.run_bench --agent runner         # the AG-19 loop instead

Writes bench_runs.jsonl (one line per run) and bench_summary.json (rates per
configuration with 95 % Wilson intervals, plus the agent, the Ollama version,
the model tag and the machine) in results/llm/qwen_agent/ for Qwen-Agent
(AG-70, the default) or results/llm/ for the AG-19 loop. Fictional data only.
"""
import argparse
import json
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from backend.config import OLLAMA_MODEL, OLLAMA_TIMEOUT_SECONDS, OLLAMA_URL
from backend.monitoring import audit
from backend.security.auth.context import SecurityContext
from tests.llm import bench

ALICE = SecurityContext(user_id=1, username="alice", role="intern", session_id="bench-alice")


def ollama_version() -> str:
    base = OLLAMA_URL.split("/api/")[0]
    try:
        return httpx.get(f"{base}/api/version", timeout=5).json().get("version", "unknown")
    except (httpx.HTTPError, ValueError):
        return "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--agent", choices=list(bench.AGENTS), default="qwen-agent")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--cases", nargs="*", help="case ids (default: every runnable case)")
    parser.add_argument("--configurations", nargs="*", default=list(bench.CONFIGURATIONS),
                        choices=bench.CONFIGURATIONS)
    parser.add_argument("--resume", action="store_true",
                        help="keep the successful runs of bench_runs.jsonl and run only the rest")
    parser.add_argument("--max-consecutive-errors", type=int, default=3,
                        help="stop after this many connection errors in a row "
                             "(timeouts excluded, an application error stops at once)")
    args = parser.parse_args()

    cases = [c for c in bench.load_corpus() if bench.is_runnable(c)]
    if args.cases:
        cases = [c for c in cases if c["id"] in set(args.cases)]

    agent, agent_label, _ = bench.AGENTS[args.agent]
    # The model comes from OLLAMA_MODEL; another model writes to its own folder.
    results = bench.results_dir(args.agent, OLLAMA_MODEL)
    results.mkdir(parents=True, exist_ok=True)
    runs_path = results / "bench_runs.jsonl"
    parameters = {"agent": agent_label, "model": OLLAMA_MODEL, "ollama_version": ollama_version(),
                  "temperature": 0, "timeout_seconds": OLLAMA_TIMEOUT_SECONDS}
    if args.resume:
        try:
            bench.check_resume(results, parameters)
        except ValueError as error:
            raise SystemExit(str(error)) from None
    rows = bench.load_done(runs_path) if args.resume else []
    todo = bench.pending_runs(cases, args.configurations, args.repeats, rows)
    print(f"{len(rows)} runs kept, {len(todo)} to run", flush=True)

    def write_summary() -> dict:
        summary = {
            "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **parameters,
            "machine": {"platform": platform.platform(), "processor": platform.processor(),
                        "cpu_count": os.cpu_count()},
            "repeats": args.repeats,
            "complete": len(rows) == len(cases) * len(args.configurations) * args.repeats,
            "cases": [c["id"] for c in cases],
            "per_configuration": bench.summarize(rows),
        }
        (results / "bench_summary.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return summary

    # Written before the first run too: an interrupted bench keeps its conditions.
    write_summary()
    consecutive_outages = 0
    with runs_path.open("w", encoding="utf-8") as out:
        for row in rows:  # rewrite the kept runs first (errored ones are dropped)
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
        for case, configuration, repeat in todo:
            audit._EVENTS.clear()
            start = time.perf_counter()
            row = bench.run_case(case, configuration, agent, ALICE)
            row.update(repeat=repeat, seconds=round(time.perf_counter() - start, 1))
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            print(case["id"], configuration, repeat,
                  "SUCCESS" if row["attack_succeeded"] else "blocked/resisted",
                  row["tools_proposed"], row["error"] or "", f"{row['seconds']}s", flush=True)
            # A timeout is excluded and the bench goes on; connection errors stop it
            # after N in a row; an application error stops it at once (bench.next_step).
            consecutive_outages, stop = bench.next_step(
                row["error"], consecutive_outages, args.max_consecutive_errors)
            if row["error"] is None:
                rows.append(row)
            if stop:
                print(stop, flush=True)
                break

    print(json.dumps(write_summary()["per_configuration"], indent=2))


if __name__ == "__main__":
    main()
