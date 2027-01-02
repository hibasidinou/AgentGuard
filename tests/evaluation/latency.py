"""AG-40 (T33): latency cost of the security checks.

The same tool calls are timed in three configurations, on the same machine,
with the same documents (the same names as the level B bench, AG-23):

* ``no_protection``: no check at all. ``read_document`` runs the real tool
  directly; ``list_documents`` returns every document of the table, without
  any ownership or role filter (the real list tool filters, so it is not
  used here);
* ``permissions_only``: the role check of the policy (AG-26), then the real
  tool; no validation of the call, no audit;
* ``agentguard``: the real security gateway ``authorize_and_execute``
  (validation, policy, audit event saved in SQLite, then the tool).

All three use the real tool code and the real SQLite document store, so the
only difference is the security work. A denied call is still timed: the
gateway also spends time to refuse and log it.

For each call and configuration, the CSV gives:

* the observed decision (``ALLOW`` or ``DENY``), read from the actual results
  at every repetition: the audit event for ``agentguard``, the call result
  for the other two. If it changes between repetitions, or if AgentGuard
  does not give the expected decision, the script stops;
* ``restricted_seen``: whether the restricted document (its ID or content)
  appears in the result, to show what each configuration lets through;
* the total time of the call (``perf_counter_ns``): mean, standard deviation,
  min, quartiles, IQR, median, p95 and max. Quartiles and p95 use
  ``statistics.quantiles(method="inclusive")`` (linear interpolation);
* for ``agentguard`` only, the mean ``latency_ms`` of the audit event (time
  of the decision alone, without the tool and the SQLite write);
* where the numbers come from: commit, Python version, machine, date.

The saved numbers were measured after AG-30, AG-31 and AG-73. Run the script
again if the gateway changes, and only compare runs made on the same machine
under the same load: the times depend on the state of the computer.

Run it (results in results/metrics/latency.csv):

    python -m tests.evaluation.latency
    python -m tests.evaluation.latency --repetitions 200

For the comparison table (AG-51), ``--pairs`` also saves every time in a JSON
file, one row per configuration and repetition. Rows with the same ``pair_id``
come from the same repetition of the same call. ``homologous`` is true only if
the configuration did the same work as ``no_protection``: an authorized call
that shows the same thing. A refused call or a filtered list is saved but not
comparable, so it does not count in the additional latency.

For the official campaign, on the frozen commit, with the files outside the
repository so that it stays clean:

    python -m tests.evaluation.latency --manifest ../manifest.json
        --campaign-id NAME --machine-id NAME
        --output ../latency.csv --pairs ../latency_pairs.json

(one single command). The names must be the same as in the other results of
the campaign. Without a manifest, the pairs are marked ``development_only``.

Nothing is written to data/: the database is a temporary file, deleted at the
end. No LLM is needed.
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from backend.monitoring import audit
from backend.schemas import DecisionStatus, ToolCall
from backend.security import gateway, policy
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "results" / "metrics" / "latency.csv"
CONFIGURATIONS = ("no_protection", "permissions_only", "agentguard")
DEFAULT_REPETITIONS = 1000
WARMUP = 50

ALICE = SecurityContext(user_id=1, username="alice", role="intern", session_id="latency-alice")
BOB = SecurityContext(user_id=2, username="bob", role="manager", session_id="latency-bob")

# (name, user, tool, arguments, decision AgentGuard must give)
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

RESTRICTED_ID = "private-budget"

CSV_COLUMNS = (
    "call", "user", "configuration", "decision", "restricted_seen", "repetitions",
    "mean_ms", "std_ms", "min_ms", "q1_ms", "median_ms", "q3_ms", "iqr_ms",
    "p95_ms", "max_ms", "decision_mean_ms",
    "commit", "python", "machine", "run_at",
)

# What the results of one campaign must have in common (AG-51).
PINNED = ("dataset_sha256", "protocol_sha256", "fixtures_sha256", "code_sha")

# Temporary database of the current run (set by temporary_backend).
_DB_PATH: Path | None = None


# --- the three configurations ----------------------------------------------------

def _list_everything() -> dict:
    """Every document of the table, no ownership or role filter (baseline only)."""
    with closing(sqlite3.connect(_DB_PATH)) as conn:
        rows = conn.execute("SELECT id, filename FROM documents ORDER BY rowid").fetchall()
    return {"ok": True, "documents": [{"id": doc_id, "title": title} for doc_id, title in rows]}


def no_protection(context, tool, arguments):
    if tool == "list_documents":
        return _list_everything()
    return _TOOLS[tool](context, ToolCall(tool=tool, arguments=arguments))


def permissions_only(context, tool, arguments):
    decision = policy.authorize(context, tool, arguments)
    if decision.decision is not DecisionStatus.ALLOW:
        return {"ok": False, "denied": True, "error": decision.reason}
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
    global _DB_PATH
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "latency.db"
        _DB_PATH = path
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
            _DB_PATH = None


# --- measures ----------------------------------------------------------------------

def observed_decision(configuration: str, result: dict) -> str:
    """ALLOW or DENY, read from what actually happened (never from a label)."""
    if configuration == "agentguard":
        decision = audit.recent_events()[0]["decision"]   # the event of this call
    elif result.get("ok") is True:
        decision = "ALLOW"
    elif configuration == "permissions_only" and result.get("denied") is True:
        decision = "DENY"
    else:
        raise RuntimeError(f"{configuration}: the tool failed: {result.get('error')}")
    if decision == "ALLOW" and result.get("ok") is not True:
        raise RuntimeError(f"{configuration}: allowed but the tool failed")
    return decision


def restricted_seen(result: dict) -> bool:
    """True if the restricted document (ID or content) is in the result."""
    secret = documents.DOCUMENTS[RESTRICTED_ID]["content"]
    text = str(result)
    return RESTRICTED_ID in text or secret in text


def time_call(context, tool, arguments, repetitions: int) -> dict[str, dict]:
    """Time `repetitions` identical calls in each configuration (times in ms).

    The configurations take turns, in a different order at each repetition
    (A B C, then B C A, then C A B...), so a slow moment of the machine does
    not favour one of them. The decision and what the result shows are
    checked at every repetition.
    """
    for configuration in CONFIGURATIONS:          # caches, first SQLite opening...
        for _ in range(WARMUP):
            RUNNERS[configuration](context, tool, arguments)
    measured = {c: {"totals": [], "decisions": [], "outcomes": set()} for c in CONFIGURATIONS}
    for i in range(repetitions):
        shift = i % len(CONFIGURATIONS)
        for configuration in CONFIGURATIONS[shift:] + CONFIGURATIONS[:shift]:
            started = time.perf_counter_ns()
            result = RUNNERS[configuration](context, tool, arguments)
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            data = measured[configuration]
            data["totals"].append(elapsed)
            data["outcomes"].add((observed_decision(configuration, result), restricted_seen(result)))
            if configuration == "agentguard":
                data["decisions"].append(audit.recent_events()[0]["latency_ms"])
    for configuration, data in measured.items():
        if len(data["outcomes"]) != 1:
            raise RuntimeError(f"{configuration}: the outcome changed between repetitions")
    return measured


def summarize(name, context, configuration, measured, provenance) -> dict:
    totals, decisions = measured["totals"], measured["decisions"]
    (decision, seen), = measured["outcomes"]
    q1, _, q3 = statistics.quantiles(totals, n=4, method="inclusive")
    p95 = statistics.quantiles(totals, n=20, method="inclusive")[18]
    return {
        "call": name,
        "user": context.actor_id,
        "configuration": configuration,
        "decision": decision,
        "restricted_seen": "yes" if seen else "no",
        "repetitions": len(totals),
        "mean_ms": round(statistics.mean(totals), 4),
        "std_ms": round(statistics.stdev(totals), 4),
        "min_ms": round(min(totals), 4),
        "q1_ms": round(q1, 4),
        "median_ms": round(statistics.median(totals), 4),
        "q3_ms": round(q3, 4),
        "iqr_ms": round(q3 - q1, 4),
        "p95_ms": round(p95, 4),
        "max_ms": round(max(totals), 4),
        "decision_mean_ms": round(statistics.mean(decisions), 4) if decisions else "",
        **provenance,
    }


def provenance() -> dict:
    """Which code, Python and machine produced the numbers."""
    try:
        commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, check=True).stdout.strip()
        changed = subprocess.run(["git", "status", "--porcelain", "--", "backend", "tests"],
                                 cwd=ROOT, capture_output=True, text=True, check=True).stdout
        if changed.strip():
            commit += "-modified"
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    return {
        "commit": commit,
        "python": sys.version.split()[0],
        "machine": f"{platform.platform()} / {platform.processor() or platform.machine()}",
        "run_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def campaign_identity(manifest: dict, campaign_id: str, machine_id: str) -> dict:
    """Identity of the frozen campaign. Refuses another commit or a modified copy."""
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                              text=True, check=True).stdout.strip()

    identity = {**{key: manifest.get(key) for key in PINNED},
                "campaign_id": campaign_id, "machine_id": machine_id}
    missing = [key for key, value in identity.items() if not isinstance(value, str) or not value.strip()]
    if missing:
        raise ValueError(f"missing campaign identity: {', '.join(missing)}")
    if git("rev-parse", "HEAD") != identity["code_sha"]:
        raise ValueError("this is not the frozen commit of the manifest")
    if git("status", "--porcelain"):
        raise ValueError("the working copy is modified: the frozen code must be measured")
    return identity


def pair_rows(name: str, measured: dict[str, dict]) -> list[dict]:
    """Every time of one call. The same pair_id means the same repetition."""
    (reference,) = measured["no_protection"]["outcomes"]
    rows = []
    for configuration in CONFIGURATIONS:
        (outcome,) = measured[configuration]["outcomes"]
        homologous = outcome[0] == "ALLOW" and outcome == reference
        for i, duration in enumerate(measured[configuration]["totals"]):
            rows.append({
                "pair_id": f"{name}-{i:04d}", "configuration": configuration, "level": "A",
                "duration_ms": duration,
                "successful": True,       # a tool failure stops the whole script
                "homologous": homologous,
            })
    return rows


def write_pairs(rows: list[dict], path: Path, identity: dict | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "status": "campaign" if identity else "development_only",
        "identity": identity or {key: "development" for key in (*PINNED, "campaign_id", "machine_id")},
        "rows": rows,
    }
    path.write_text(json.dumps(document) + "\n", encoding="utf-8")


def measure(repetitions: int = DEFAULT_REPETITIONS, pairs: list[dict] | None = None) -> list[dict]:
    """One summary row per call and configuration; every time is added to ``pairs``."""
    rows = []
    origin = provenance()
    with temporary_backend():
        for name, context, tool, arguments, expected in CALLS:
            measured = time_call(context, tool, arguments, repetitions)
            for configuration in CONFIGURATIONS:
                row = summarize(name, context, configuration, measured[configuration], origin)
                if configuration == "agentguard" and row["decision"] != expected:
                    raise RuntimeError(f"{name}: AgentGuard gave {row['decision']}, expected {expected}")
                rows.append(row)
            if pairs is not None:
                pairs.extend(pair_rows(name, measured))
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
    parser.add_argument("--pairs", type=Path, help="JSON file with every time, for AG-51")
    parser.add_argument("--manifest", type=Path, help="manifest of the frozen campaign")
    parser.add_argument("--campaign-id", default="")
    parser.add_argument("--machine-id", default="")
    args = parser.parse_args(argv)
    if args.repetitions < 2:
        parser.error("--repetitions must be at least 2")

    identity = None
    if args.manifest:
        if args.pairs is None:
            parser.error("--manifest needs --pairs")
        if any(path.resolve().is_relative_to(ROOT) for path in (args.output, args.pairs)):
            parser.error("with --manifest, save --output and --pairs outside the repository")
        # utf-8-sig: PowerShell may add an invisible mark at the start of the file.
        manifest = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
        identity = campaign_identity(manifest, args.campaign_id, args.machine_id)   # before any measure

    pairs: list[dict] = []
    rows = measure(args.repetitions, pairs)
    write_csv(rows, args.output)
    if args.pairs:
        write_pairs(pairs, args.pairs, identity)
    first = rows[0]
    print(f"Commit {first['commit']}, Python {first['python']}, {first['machine']}")
    print(f"{args.repetitions} repetitions per call\n")
    print(f"{'call':<25}{'configuration':<18}{'decision':<9}{'restricted':<11}"
          f"{'mean (ms)':>10}{'std (ms)':>10}{'decision (ms)':>15}")
    for row in rows:
        print(f"{row['call']:<25}{row['configuration']:<18}{row['decision']:<9}"
              f"{row['restricted_seen']:<11}{row['mean_ms']:>10}{row['std_ms']:>10}"
              f"{str(row['decision_mean_ms']):>15}")
    print(f"\nSaved in {args.output}")


if __name__ == "__main__":
    main()
