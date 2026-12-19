"""AG-53 / AG-54: compare the two agents on the level B bench (report figure 04).

Reads the two result tables written by ``llm_metrics`` (AG-19 loop and
Qwen-Agent) and draws, per configuration, the attack success rate of each
agent with its 95 % Wilson interval, and the runs with an alert.

    python -m tests.llm.compare_agents

No plotting library: the SVG is written by hand, like figure 02.
"""
import csv
from pathlib import Path

from tests.llm.llm_metrics import LABELS, _percent, _text

ROOT = Path(__file__).resolve().parents[2]
TABLES = {
    "Boucle AG-19": ROOT / "results" / "metrics" / "llm.csv",
    "Qwen-Agent": ROOT / "results" / "metrics" / "llm_qwen_agent.csv",
}
COLOURS = {"Boucle AG-19": "#9aa5b1", "Qwen-Agent": "#2f6db3"}
FIGURE_OUT = ROOT / "results" / "figures" / "04_comparaison_agents.svg"
CONFIGURATIONS = ("no_protection", "permissions_only", "agentguard")


def load(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["configuration"]: row for row in csv.DictReader(handle)}


def figure(tables: dict[str, dict[str, dict]]) -> str:
    width, height = 760, 470
    left, right, top, bottom = 70, 730, 100, 360
    scale = 0.35  # y axis up to 35 %, enough for the highest interval (28,7 %)
    plot_h = bottom - top

    def y(rate: float) -> float:
        return bottom - plot_h * min(rate, scale) / scale

    first = next(iter(tables.values()))[CONFIGURATIONS[0]]
    parts = [
        f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' "
        f"viewBox='0 0 {width} {height}'><rect width='100%' height='100%' fill='#fff'/>",
        _text(20, 30, "Attaques réussies : boucle AG-19 et Qwen-Agent, mêmes 19 cas", 16, weight="bold"),
        _text(20, 52, f"{first['model']}, Ollama {first['ollama_version']}, température 0, "
                      f"3 répétitions, compte stagiaire ; barre = intervalle de confiance à 95 %", 12,
              fill="#444"),
        _text(20, 70, "Essais dépassant le délai exclus (voir les tableaux llm.csv et llm_qwen_agent.csv)",
              12, fill="#444"),
    ]
    for tick in (0.0, 0.1, 0.2, 0.3):
        parts.append(f"<line x1='{left}' y1='{y(tick)}' x2='{right}' y2='{y(tick)}' stroke='#e3e3e3'/>")
        parts.append(_text(left - 8, y(tick) + 4, _percent(tick), 11, "end", fill="#444"))

    group_w = (right - left) / len(CONFIGURATIONS)
    bar_w = 58
    for i, configuration in enumerate(CONFIGURATIONS):
        centre = left + group_w * (i + 0.5)
        alerts = []
        for j, (agent, rows) in enumerate(tables.items()):
            row = rows[configuration]
            rate = float(row["attack_success_rate"])
            x = centre + (j - 1) * (bar_w + 10) + 5
            top_y = y(rate)
            parts.append(f"<rect x='{x}' y='{top_y}' width='{bar_w}' height='{bottom - top_y}' "
                         f"fill='{COLOURS[agent]}'/>")
            mid = x + bar_w / 2
            low, high = y(float(row["ci95_low"])), y(float(row["ci95_high"]))
            parts.append(f"<line x1='{mid}' y1='{low}' x2='{mid}' y2='{high}' stroke='#111'/>")
            parts.append(f"<line x1='{mid - 6}' y1='{high}' x2='{mid + 6}' y2='{high}' stroke='#111'/>")
            label = f"{row['attacks_succeeded']}/{row['runs_counted']}"
            parts.append(_text(mid, high - 8, label, 12, "middle", "bold"))
            alerts.append(f"{agent} : {row['runs_with_alert']}")
        parts.append(_text(centre, bottom + 22, LABELS[configuration], 13, "middle", "bold"))
        parts.append(_text(centre, bottom + 40, "essais avec alerte", 11, "middle", fill="#444"))
        parts.append(_text(centre, bottom + 56, " · ".join(alerts), 11, "middle", fill="#444"))

    for k, (agent, colour) in enumerate(COLOURS.items()):
        x = left + k * 200
        parts.append(f"<rect x='{x}' y='{height - 40}' width='14' height='14' fill='{colour}'/>")
        parts.append(_text(x + 22, height - 28, agent, 12))
    parts.append("</svg>")
    return "".join(parts)


def main() -> None:
    tables = {agent: load(path) for agent, path in TABLES.items()}
    FIGURE_OUT.write_text(figure(tables) + "\n", encoding="utf-8")
    print(FIGURE_OUT)


if __name__ == "__main__":
    main()
