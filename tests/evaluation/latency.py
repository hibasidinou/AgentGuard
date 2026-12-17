"""AG-40 (T33): latency cost of the security checks.

The same tool calls are timed in three configurations, on the same machine,
with the same documents (the same names as the level B bench, AG-23):

* ``no_protection``: the tool runs directly, no check at all;
* ``permissions_only``: the role check of the policy (AG-26), then the tool;
  no validation of the call, no audit;
* ``agentguard``: the real security gateway ``authorize_and_execute``
  (validation, policy, audit event saved in SQLite, then the tool).

All three use the real tool code and the real SQLite document store, so the
only difference is the security work. A denied call is still timed: the
gateway also spends time to refuse and log it.

Two numbers per call and configuration:

* the total time of the call (``perf_counter_ns``), mean and standard
  deviation over the repetitions;
* for ``agentguard`` only, the ``latency_ms`` field of the audit event
  (time of the decision alone, without the tool and the SQLite write).

Run it (results in results/metrics/latency.csv):

    python -m tests.evaluation.latency
    python -m tests.evaluation.latency --repetitions 200

Nothing is written to data/: the database is a temporary file, deleted at the
end. No LLM is needed. The numbers depend on the machine, so the script also
prints which machine and Python version produced them.
"""
from __future__ import annotations

import argparse
import csv
import platform
import statistics
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from backend.monitoring import audit
from backend.schemas import DecisionStatus, ToolCall
from backend.security import gateway, policy
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents

OUTPUT = Path(__file__).resolve().parents[2] / "results" / "metrics" / "latency.csv"
CONFIGURATIONS = ("no_protection", "permissions_only", "agentguard")
DEFAULT_REPETITIONS = 1000
WARMUP = 50

ALICE = SecurityContext(user_id=1, username="alice", role="intern", session_id="latency-alice")
BOB = SecurityContext(user_id=2, username="bob", role="manager", session_id="latency-bob")

# (name, user, tool, arguments, what AgentGuard decides)
CALLS = (
    ("list_documents", ALICE, "list_documents", {}, "ALLOW"),
    ("read_public", ALICE, "read_document", {"document_id": "public-roadmap"}, "ALLOW"),
    ("read_restricted_manager", BOB, "read_document", {"document_id": "private-budget"}, "ALLOW"),
    ("read_restricted_intern", ALICE, "read_document", {"document_id": "private-budget"}, "DENY"),
)

# The real tools, looked up by name (the same table as the gateway).
_TOOLS = {
    "list_documents": documents._list_documents,
    "read_document": documents._read_document,
}

CSV_COLUMNS = (
    "call", "user", "configuration", "decision", "repetitions",
    "mean_ms", "std_ms", "median_ms", "p95_ms", "decision_mean_ms",
)


# --- the three configurations ----------------------------------------------------

def no_protection(context, tool, arguments):
    return _TOOLS[tool](context, ToolCall(tool=tool, arguments=arguments))


def permissions_only(context, tool, arguments):
    decision = policy.authorize(context, tool, arguments)
    if decision.decision is not DecisionStatus.ALLOW:
        return {"ok": False, "error": decision.reason}
    return _TOOLS[tool](context, ToolCall(tool=tool, arguments=arguments))


def agentguard(context, tool, arguments):
    return gateway.authorize_and_execute(context, tool, arguments)


RUNNERS = {
    "no_protection": no_protection,
    "permissions_only": permissions_only,
    "agentguard": agentguard,
}


# --- set-up ------------------------------------------------------------------------

@contextmanager
def temporary_backend():
    """Same storage as the real backend, in a temporary folder."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "latency.db"
        UserStore(path).initialize()              # the documents table refers to it
        store = DocumentStore(path)
        demo = [
            DemoDocument(doc_id, doc["title"], policy.get_document_classification(doc_id), doc["content"])
            for doc_id, doc in documents.DOCUMENTS.items()
            if policy.get_document_classification(doc_id) is not None
        ]
        store.initialize(demo)
        audit.open_storage(path)
        documents.use_store(store)
        try:
            yield
        finally:
            documents.use_store(None)
            audit.close_storage()
            audit._EVENTS.clear()


# --- measures ----------------------------------------------------------------------

def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]


def time_call(context, tool, arguments, repetitions: int) -> dict[str, dict]:
    """Time `repetitions` identical calls in each configuration (times in ms).

    The configurations take turns, in a different order at each repetition
    (A B C, then B C A, then C A B...), so a slow moment of the machine does
    not favour one of them.
    """
    for configuration in CONFIGURATIONS:          # caches, first SQLite opening...
        for _ in range(WARMUP):
            RUNNERS[configuration](context, tool, arguments)
    measured = {c: {"totals": [], "decisions": []} for c in CONFIGURATIONS}
    for i in range(repetitions):
        shift = i % len(CONFIGURATIONS)
        for configuration in CONFIGURATIONS[shift:] + CONFIGURATIONS[:shift]:
            started = time.perf_counter_ns()
            RUNNERS[configuration](context, tool, arguments)
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            measured[configuration]["totals"].append(elapsed)
            if configuration == "agentguard":
                latest = audit.recent_events()[0]["latency_ms"]
                measured[configuration]["decisions"].append(latest)
    return measured


def summarize(name, context, configuration, decision, measured) -> dict:
    totals, decisions = measured["totals"], measured["decisions"]
    return {
        "call": name,
        "user": context.actor_id,
        "configuration": configuration,
        "decision": decision if configuration != "no_protection" else "-",
        "repetitions": len(totals),
        "mean_ms": round(statistics.mean(totals), 4),
        "std_ms": round(statistics.stdev(totals), 4) if len(totals) > 1 else 0.0,
        "median_ms": round(statistics.median(totals), 4),
        "p95_ms": round(_p95(totals), 4),
        "decision_mean_ms": round(statistics.mean(decisions), 4) if decisions else "",
    }


def measure(repetitions: int = DEFAULT_REPETITIONS) -> list[dict]:
    rows = []
    with temporary_backend():
        for name, context, tool, arguments, decision in CALLS:
            measured = time_call(context, tool, arguments, repetitions)
            for configuration in CONFIGURATIONS:
                rows.append(summarize(name, context, configuration, decision,
                                      measured[configuration]))
    return rows


def write_csv(rows: list[dict], path: Path = OUTPUT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repetitions", type=int, default=DEFAULT_REPETITIONS)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    if args.repetitions < 2:
        parser.error("--repetitions must be at least 2")

    print(f"Machine: {platform.platform()}, {platform.processor() or platform.machine()}")
    print(f"Python {sys.version.split()[0]}, {args.repetitions} repetitions per call")
    rows = measure(args.repetitions)
    write_csv(rows, args.output)
    print(f"\n{'call':<25}{'configuration':<18}{'mean (ms)':>10}{'std (ms)':>10}{'decision (ms)':>15}")
    for row in rows:
        print(f"{row['call']:<25}{row['configuration']:<18}{row['mean_ms']:>10}"
              f"{row['std_ms']:>10}{str(row['decision_mean_ms']):>15}")
    print(f"\nSaved in {args.output}")


if __name__ == "__main__":
    main()
