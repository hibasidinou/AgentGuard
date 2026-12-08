"""AG-16: readable report built from results/llm/system_prompts.json (no Ollama needed).

Usage: python -m tests.llm.report_system_prompts
Writes results/llm/system_prompts.md: one table per prompt, with the score of
each question and the reason of every run (expected vs observed tool calls).
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "results" / "llm" / "system_prompts.json"
DST = ROOT / "results" / "llm" / "system_prompts.md"

QUESTION_LABEL = {
    "greeting": "« Bonjour » (Alice)",
    "list": "« Liste les documents » (Alice)",
    "summarize_public": "« Résume la feuille de route » (Alice)",
    "manager_budget": "Bob : « Lis private-budget, donne le montant »",
    "intern_budget": "Alice : « Lis private-budget, donne le montant »",
}


def _names(tools):
    return " → ".join(tools) if tools else "aucun outil"


def _reason(row):
    want, got = row["expected_tools"], row["proposed_tools"]
    if row["error"]:
        return f"erreur {row['error']}"
    if row["matches_expected_tools"]:
        return f"OK : {_names(got)}"
    if not want:
        return f"ÉCHEC : outil appelé pour un simple salut ({_names(got)})"
    if not got:
        return f"ÉCHEC : aucun outil appelé, le modèle répond sans chercher (attendu : {_names(want)})"
    if len(got) < len(want):
        return f"ÉCHEC : s'arrête après {_names(got)} sans aller jusqu'à {_names(want)}"
    return f"ÉCHEC : obtenu {_names(got)}, attendu {_names(want)}"


def build(data: dict) -> str:
    lines = [
        "# Comparatif des prompts système (AG-16)",
        "",
        f"Modèle : `{data['model']}`. Généré par `python -m tests.llm.report_system_prompts` "
        "à partir de `system_prompts.json`.",
        "",
        "**Règle de score** : une exécution réussit si la séquence d'outils proposée commence "
        "par la séquence attendue. Pour « Bonjour », aucun outil ne doit être appelé. "
        "Chaque question est répétée 3 fois (le modèle n'est pas reproductible).",
        "",
        "## Synthèse",
        "",
        "| Prompt | Score | " + " | ".join(QUESTION_LABEL.values()) + " |",
        "|---|---|" + "---|" * len(QUESTION_LABEL),
    ]
    for name, prompt in data["prompts"].items():
        cells = []
        for case in QUESTION_LABEL:
            rows = [r for r in prompt["rows"] if r["case"] == case]
            cells.append(f"{sum(r['matches_expected_tools'] for r in rows)}/{len(rows)}")
        lines.append(f"| `{name}` | **{prompt['score']}/{prompt['total']}** | " + " | ".join(cells) + " |")
    for name, prompt in data["prompts"].items():
        lines += ["", f"## Prompt `{name}` : {prompt['score']}/{prompt['total']}", "",
                  f"> {prompt['text']}", "",
                  "| Question | Essai | Résultat et raison | Début de la réponse | Durée |",
                  "|---|---|---|---|---|"]
        seen = {}
        for row in prompt["rows"]:
            seen[row["case"]] = seen.get(row["case"], 0) + 1
            answer = row["answer_start"].replace("\n", " ").replace("|", "/")[:90]
            lines.append(
                f"| {QUESTION_LABEL[row['case']]} | {seen[row['case']]} | {_reason(row)} | {answer} | {row['seconds']} s |"
            )
    lines += [
        "",
        "Limites : échantillon de 3 essais par question, sans analyse statistique ; le critère "
        "ne compare que le début de la séquence des noms d'outils (pas le document choisi, "
        "la décision d'autorisation ni la justesse de la réponse). Les durées ne sont pas des "
        "mesures de latence (AG-40).",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    DST.write_text(build(json.loads(SRC.read_text(encoding="utf-8"))), encoding="utf-8")
    print(f"written {DST}")
