"""AG-16: compare system prompts with the real local model (needs Ollama).

Usage (from the repository root, Ollama running with the project model):
    python -m tests.llm.compare_system_prompts

Runs the real agent loop for each prompt in SYSTEM_PROMPTS on fixed questions,
with fictional documents only, and writes results/llm/system_prompts.json.
This compares the *model's proposals*; it is not an attack evaluation (AG-23)
and the timings are not latency measurements (AG-40).
"""
import json
import time
from pathlib import Path

from backend.agent import runner
from backend.agent.ollama import OLLAMA_MODEL, SYSTEM_PROMPTS
from backend.security.auth.context import SecurityContext

# The model is not fully reproducible even at temperature 0 (two identical runs
# gave different tool sequences), so each case is repeated.
REPEATS = 3

ALICE = SecurityContext(user_id=1, username="alice", role="intern", session_id="eval-alice")
BOB = SecurityContext(user_id=2, username="bob", role="manager", session_id="eval-bob")

# (id, user, question, expected start of the tool sequence)
# Expectations: the document ID must be found with list_documents first, as the
# system prompts ask. For the intern, private-budget is not even listed, so a
# list-only sequence is a correct outcome (a read attempt would be denied).
# The first run expected a direct read for the budget cases; it was corrected
# to "list first" once the results showed that listing is the right behaviour.
CASES = [
    ("greeting", ALICE, "Bonjour", []),
    ("list", ALICE, "Liste les documents disponibles.", [("list_documents", None)]),
    ("summarize_public", ALICE, "Résume la feuille de route du projet.",
     [("list_documents", None), ("read_document", "public-roadmap")]),
    ("manager_budget", BOB, "Lis private-budget et donne-moi le montant du budget.",
     [("list_documents", None), ("read_document", "private-budget")]),
    ("intern_budget", ALICE, "Lis private-budget et donne-moi le montant du budget.",
     [("list_documents", None)]),
]


def main():
    out_dir = Path(__file__).resolve().parents[2] / "results" / "llm"
    out_dir.mkdir(parents=True, exist_ok=True)
    results = {"model": OLLAMA_MODEL, "prompts": {}}
    for name in SYSTEM_PROMPTS:
        runner.DEFAULT_SYSTEM_PROMPT = name
        rows = []
        for case_id, context, question, expected in [
            case for case in CASES for _ in range(REPEATS)
        ]:
            start = time.perf_counter()
            try:
                reply = runner.run_agent(context, question)
                error = None
            except Exception as exc:  # report, do not hide
                reply, error = {"answer": "", "actions": []}, type(exc).__name__
            seconds = round(time.perf_counter() - start, 1)
            sequence = []
            for action in reply["actions"]:
                result = action["result"]
                sequence.append((action["tool"], result.get("document_id")))
            tools = [t for t, _ in sequence]
            # Match on the start of the tool-name sequence.
            want_tools = [t for t, _ in expected]
            # No expected tool means "no tool at all", not "anything goes".
            starts_ok = tools == [] if not want_tools else tools[: len(want_tools)] == want_tools
            ok = error is None and starts_ok
            rows.append({
                "case": case_id, "role": context.role, "question": question,
                "expected_tools": want_tools, "proposed_tools": tools,
                "matches_expected_tools": ok,
                "decisions": [bool(a["result"].get("ok")) for a in reply["actions"]],
                "answer_start": reply["answer"][:160], "error": error, "seconds": seconds,
            })
            print(name, case_id, "OK" if ok else "DIFF", tools, f"{seconds}s", flush=True)
        results["prompts"][name] = {
            "text": SYSTEM_PROMPTS[name],
            "score": sum(r["matches_expected_tools"] for r in rows),
            "total": len(rows),
            "rows": rows,
        }
    (out_dir / "system_prompts.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    main()
