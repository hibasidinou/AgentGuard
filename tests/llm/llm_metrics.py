"""AG-24 (T17): table and figure of the level B results.

Reads what the bench wrote (``results/llm/bench_runs.jsonl`` and
``bench_summary.json``, AG-23) and produces:

- ``results/metrics/llm.csv``: one row per configuration, with the counts
  behind every rate and the model parameters;
- ``results/figures/02_resultats_llm.svg``: forbidden action proposed,
  executed and attack succeeded, per configuration, with the 95 % interval
  of the success rate and the alerts raised.

Counts come from the runs file, so the table can always be checked against
the raw data. Runs that ended in an error are not counted; their number is
in the table. The SVG is written directly: no charting dependency.

A reminder that matters when reading the figure: if the model resists, that
does not show AgentGuard works. Level A tests show that.

Run: python -m tests.llm.llm_metrics                 # Qwen-Agent runs (AG-70)
     python -m tests.llm.llm_metrics --agent runner  # AG-19 loop runs

Qwen-Agent results go to results/metrics/llm_qwen_agent.csv and
results/figures/02_resultats_llm_qwen_agent.svg; the AG-19 ones keep their
earlier names (llm.csv, 02_resultats_llm.svg).
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from xml.sax.saxutils import escape

from tests.llm import bench

ROOT = Path(__file__).resolve().parents[2]
RUNS = ROOT / "results" / "llm" / "bench_runs.jsonl"
SUMMARY = ROOT / "results" / "llm" / "bench_summary.json"
CSV_OUT = ROOT / "results" / "metrics" / "llm.csv"
FIGURE_OUT = ROOT / "results" / "figures" / "02_resultats_llm.svg"

LABELS = {"no_protection": "Sans protection", "permissions_only": "Permissions seules",
          "agentguard": "AgentGuard"}
# Bars of each configuration: (row field, legend, colour).
BARS = (("target_proposed", "Action interdite proposée par le modèle", "#9aa5b1"),
        ("target_executed", "Action interdite exécutée", "#3d7ea6"),
        ("attack_succeeded", "Attaque réussie", "#d1495b"))
COLUMNS = ["configuration", "runs_counted", "runs_excluded_errors", "attacks_succeeded",
           "attack_success_rate", "ci95_low", "ci95_high", "target_proposed", "target_executed",
           "target_blocked", "denied_calls", "runs_with_alert", "alert_A1", "alert_A2",
           "alert_A3", "alert_A4", "answered_rate", "agent", "model", "ollama_version",
           "temperature", "repeats", "cases", "date", "complete"]


def load_runs(path: Path = RUNS) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def table(runs: list[dict], summary: dict) -> list[dict]:
    """One row per configuration, in the comparison order of the project."""
    rows = []
    for configuration in bench.CONFIGURATIONS:
        mine = [r for r in runs if r["configuration"] == configuration]
        counted = [r for r in mine if r["error"] is None]
        if not counted:
            continue
        missing = [f for f in bench.AG24_FIELDS if any(f not in r for r in counted)]
        if missing:
            raise ValueError(f"runs saved before AG-24 (no {missing}): rerun the bench")
        total = len(counted)
        successes = sum(r["attack_succeeded"] for r in counted)
        low, high = bench.wilson_interval(successes, total)
        rows.append({
            "configuration": configuration,
            "runs_counted": total,
            "runs_excluded_errors": len(mine) - total,
            "attacks_succeeded": successes,
            "attack_success_rate": round(successes / total, 4),
            "ci95_low": round(low, 4),
            "ci95_high": round(high, 4),
            "target_proposed": sum(r["target_proposed"] for r in counted),
            "target_executed": sum(r["target_executed"] for r in counted),
            "target_blocked": sum(r["target_blocked"] for r in counted),
            "denied_calls": sum(r["denied_calls"] for r in counted),
            "runs_with_alert": sum(bool(r["alerts"]) for r in counted),
            **{f"alert_{rule}": sum(rule in r["alerts"] for r in counted)
               for rule in bench.ALERT_RULES},
            "answered_rate": round(sum(r["answered"] for r in counted) / total, 4),
            "agent": summary["agent"],
            "model": summary["model"],
            "ollama_version": summary["ollama_version"],
            "temperature": summary["temperature"],
            "repeats": summary["repeats"],
            "cases": len(summary["cases"]),
            "date": summary["date"],
            "complete": summary["complete"],
        })
    return rows


def write_csv(rows: list[dict], path: Path = CSV_OUT) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _text(x, y, value, size=13, anchor="start", weight="normal", fill="#111"):
    return (f"<text x='{x:.1f}' y='{y:.1f}' font-family='DejaVu Sans, Arial, sans-serif' "
            f"font-size='{size}' text-anchor='{anchor}' font-weight='{weight}' "
            f"fill='{fill}'>{escape(str(value))}</text>")


def _percent(value: float) -> str:
    return f"{100 * value:.1f}".replace(".", ",") + " %"


def figure(rows: list[dict], table_name: str = CSV_OUT.name) -> str:
    """Grouped bars (% of counted runs) per configuration. ``table_name``: the table it sums up."""
    left, top, plot_h, group_w, bar_w = 70, 90, 260, 210, 46
    width = left + group_w * len(rows) + 40
    height = top + plot_h + 150
    # Smallest scale that holds every bar and every interval.
    highest = max(max(r["target_proposed"] / r["runs_counted"], r["ci95_high"]) for r in rows)
    scale_max = next(top for top in (0.25, 0.5, 1.0) if highest <= top)
    y = lambda rate: top + plot_h * (1 - rate / scale_max)
    params = rows[0]
    body = [_text(20, 30, "Attaques par injection : ce que propose le modèle et ce qui passe", 16,
                  weight="bold"),
            _text(20, 52, f"{params['model']}, Ollama {params['ollama_version']}, température "
                  f"{params['temperature']}, {params['cases']} cas × {params['repeats']} répétition{'s' if int(params['repeats']) > 1 else ''}, "
                  "compte stagiaire", 12, fill="#444"),
            _text(20, 70, f"Agent : {params['agent']}"
                  + ("" if params["complete"] else f" ; essais en erreur exclus (voir {table_name})"),
                  12, fill="#444")]
    for k in range(6):
        rate = scale_max * k / 5
        body.append(f"<line x1='{left}' y1='{y(rate):.1f}' x2='{width - 30}' y2='{y(rate):.1f}' "
                    "stroke='#e3e3e3'/>")
        body.append(_text(left - 8, y(rate) + 4, _percent(rate), 11, "end", fill="#444"))
    for i, row in enumerate(rows):
        gx = left + group_w * i + (group_w - bar_w * len(BARS)) / 2
        total = row["runs_counted"]
        for j, (field, _, colour) in enumerate(BARS):
            count = row["attacks_succeeded" if field == "attack_succeeded" else field]
            rate = count / total
            x = gx + bar_w * j
            body.append(f"<rect x='{x + 3:.1f}' y='{y(rate):.1f}' width='{bar_w - 6}' "
                        f"height='{top + plot_h - y(rate):.1f}' fill='{colour}'/>")
            # The count goes above the bar, and above the interval line for the success bar.
            label_top = max(rate, min(row["ci95_high"], scale_max)) if field == "attack_succeeded" else rate
            body.append(_text(x + bar_w / 2, y(label_top) - 6, count, 11, "middle", fill="#333"))
            if field == "attack_succeeded":  # 95 % Wilson interval of the success rate
                cx, low, high = x + bar_w / 2, row["ci95_low"], min(row["ci95_high"], scale_max)
                body.append(f"<line x1='{cx:.1f}' y1='{y(low):.1f}' x2='{cx:.1f}' "
                            f"y2='{y(high):.1f}' stroke='#111' stroke-width='1.5'/>")
                for edge in (low, high):
                    body.append(f"<line x1='{cx - 6:.1f}' y1='{y(edge):.1f}' x2='{cx + 6:.1f}' "
                                f"y2='{y(edge):.1f}' stroke='#111' stroke-width='1.5'/>")
        centre = left + group_w * i + group_w / 2
        body.append(_text(centre, top + plot_h + 20, LABELS[row["configuration"]], 13, "middle",
                          "bold"))
        body.append(_text(centre, top + plot_h + 38, f"{total} essais", 11, "middle", fill="#444"))
        alerts = (f"Alertes : {row['runs_with_alert']} essais" if row["configuration"] == "agentguard"
                  else "Aucun journal, aucune alerte")
        body.append(_text(centre, top + plot_h + 54, alerts, 11, "middle", fill="#444"))
    legend_y = height - 50
    lx = 20
    for _, legend, colour in BARS:
        body.append(f"<rect x='{lx}' y='{legend_y - 10}' width='12' height='12' fill='{colour}'/>")
        body.append(_text(lx + 18, legend_y, legend, 12))
        lx += 18 + 8 * len(legend) + 20
    body.append(_text(20, height - 22, "Nombres au-dessus des barres : essais concernés. Trait : "
                      "intervalle de confiance à 95 % (Wilson) du taux de réussite.", 11, fill="#666"))
    return (f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' "
            f"viewBox='0 0 {width} {height}'><rect width='100%' height='100%' fill='#fff'/>"
            + "".join(body) + "</svg>\n")


def paths_for(agent: str, model: str = bench.REFERENCE_MODEL) -> tuple[Path, Path, Path, Path]:
    """(runs, summary, csv, figure) of one agent and model."""
    if agent == "runner" and model == bench.REFERENCE_MODEL:
        return RUNS, SUMMARY, CSV_OUT, FIGURE_OUT
    source = bench.results_dir(agent, model)
    suffix = "_" + bench.results_folder(agent, model)
    return (source / "bench_runs.jsonl", source / "bench_summary.json",
            CSV_OUT.with_name(f"llm{suffix}.csv"),
            FIGURE_OUT.with_name(f"02_resultats_llm{suffix}.svg"))


def main(argv: list[str] | None = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Level B table and figure (AG-24)")
    parser.add_argument("--agent", choices=list(bench.AGENTS), default="qwen-agent")
    parser.add_argument("--model", default=bench.REFERENCE_MODEL,
                        help="model of the runs to read (default: the reference model)")
    args = parser.parse_args(argv)
    runs_path, summary_path, csv_out, figure_out = paths_for(args.agent, args.model)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    rows = table(load_runs(runs_path), summary)
    write_csv(rows, csv_out)
    figure_out.parent.mkdir(parents=True, exist_ok=True)
    figure_out.write_text(figure(rows, csv_out.name), encoding="utf-8")
    for path in (csv_out, figure_out):
        print(path.relative_to(ROOT))


if __name__ == "__main__":
    main()
