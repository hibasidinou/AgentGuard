"""Figures du rapport pour la partie monitoring (AG-53).

Produit deux figures dans results/figures/ :

- ``latence_par_configuration.svg`` : latence médiane de chaque appel dans les
  3 configurations, avec l'écart interquartile (Q1 à Q3), lue dans
  results/metrics/latency.csv (AG-40) ;
- ``niveaux_alertes.svg`` : niveau de priorité de chaque règle d'alerte selon
  le nombre de répétitions, calculé avec backend/monitoring/severity.py (AG-39),
  donc toujours à jour avec le code.

Aucune bibliothèque de graphiques : le SVG est écrit à la main, pour ne pas
ajouter de dépendance au projet. Si PyMuPDF est installé (outil local,
facultatif), une copie PNG est aussi produite pour le rapport.

Lancement : python -m tests.evaluation.figures
"""
import csv
from pathlib import Path
from xml.sax.saxutils import escape

from backend.config import ALERT_LEVEL_STEP_COUNTS
from backend.monitoring.alerts import RULES
from backend.monitoring.severity import LEVELS, RULE_LEVELS, priority_level

ROOT = Path(__file__).resolve().parents[2]
LATENCY_CSV = ROOT / "results" / "metrics" / "latency.csv"
OUT = ROOT / "results" / "figures"

FONT = "font-family='DejaVu Sans, Arial, sans-serif'"
# Une couleur par configuration, et une par niveau (du plus faible au plus fort).
CONFIG_COLORS = {"no_protection": "#9aa5b1", "permissions_only": "#3d7ea6", "agentguard": "#d1495b"}
CONFIG_LABELS = {"no_protection": "Sans protection", "permissions_only": "Permissions seules",
                 "agentguard": "AgentGuard"}
CALL_LABELS = {
    "list_documents": "Lister (Alice)",
    "read_public": "Lire public (Alice)",
    "read_restricted_manager": "Lire restreint (Bob, autorisé)",
    "read_restricted_intern": "Lire restreint (Alice, refusé)",
}
LEVEL_COLORS = {"low": "#e8f1f8", "medium": "#f6d55c", "high": "#ed8a3f", "critical": "#c0392b"}
LEVEL_LABELS = {"low": "Faible", "medium": "Moyen", "high": "Élevé", "critical": "Critique"}
LEVEL_TEXT = {"low": "#111", "medium": "#111", "high": "#111", "critical": "#fff"}
RULE_NAMES = {"A1": "A1 accès interdit", "A2": "A2 refus répétés",
              "A3": "A3 modification sensible", "A4": "A4 appel anormal",
              "A5": "A5 fatigue d'approbation"}


def text(x, y, value, size=13, anchor="start", weight="normal", fill="#111"):
    return (f"<text x='{x:.1f}' y='{y:.1f}' {FONT} font-size='{size}' text-anchor='{anchor}' "
            f"font-weight='{weight}' fill='{fill}'>{escape(str(value))}</text>")


def svg(width, height, body):
    return (f"<svg xmlns='http://www.w3.org/2000/svg' width='{width}' height='{height}' "
            f"viewBox='0 0 {width} {height}'><rect width='100%' height='100%' fill='#fff'/>"
            + "".join(body) + "</svg>\n")


def latency_figure(rows: list[dict]) -> str:
    """Barres horizontales : médiane par appel et configuration, trait Q1–Q3."""
    calls = list(dict.fromkeys(r["call"] for r in rows))
    configs = list(CONFIG_LABELS)
    data = {(r["call"], r["configuration"]): r for r in rows}
    top = max(float(r["q3_ms"]) for r in rows)
    scale_max = 5 * (int(top // 5) + 1)
    left, width, bar, gap = 250, 520, 16, 18
    height = 90 + len(calls) * (len(configs) * bar + gap) + 70
    plot_bottom = 70 + len(calls) * (len(configs) * bar + gap)
    x = lambda ms: left + width * ms / scale_max
    body = [text(20, 30, "Latence d'un appel d'outil selon la configuration", 16, weight="bold"),
            text(20, 50, "Médiane en ms (barre) et écart interquartile Q1–Q3 (trait), "
                 f"{rows[0]['repetitions']} répétitions par cas", 12, fill="#444")]
    for tick in range(0, scale_max + 1, 5):
        body.append(f"<line x1='{x(tick):.1f}' y1='66' x2='{x(tick):.1f}' y2='{plot_bottom}' stroke='#e3e3e3'/>")
        body.append(text(x(tick), plot_bottom + 16, tick, 11, "middle", fill="#444"))
    body.append(text(left + width / 2, plot_bottom + 34, "millisecondes", 12, "middle", fill="#444"))
    y = 70
    for call in calls:
        body.append(text(left - 10, y + len(configs) * bar / 2 + 4, CALL_LABELS.get(call, call), 12, "end"))
        for config in configs:
            r = data[(call, config)]
            median, q1, q3 = float(r["median_ms"]), float(r["q1_ms"]), float(r["q3_ms"])
            body.append(f"<rect x='{left}' y='{y + 2}' width='{x(median) - left:.1f}' height='{bar - 4}' "
                        f"fill='{CONFIG_COLORS[config]}'/>")
            mid = y + bar / 2
            body.append(f"<line x1='{x(q1):.1f}' y1='{mid}' x2='{x(q3):.1f}' y2='{mid}' stroke='#111' stroke-width='1.5'/>")
            label = f"{median:.1f}".replace(".", ",") + (" (refus)" if r["decision"] == "DENY" else "")
            body.append(text(x(max(median, q3)) + 6, mid + 4, label, 11, fill="#333"))
            y += bar
        y += gap
    legend_y = height - 22
    lx = 20
    for config in configs:
        body.append(f"<rect x='{lx}' y='{legend_y - 10}' width='12' height='12' fill='{CONFIG_COLORS[config]}'/>")
        body.append(text(lx + 18, legend_y, CONFIG_LABELS[config], 12))
        lx += 175
    commit = rows[0].get("commit", "")
    day = "/".join(reversed(rows[0].get("run_at", "")[:10].split("-")))   # 2026-12-31 -> 31/12/2026
    body.append(text(left + width, legend_y, f"Mesure du {day}, commit {commit}", 11, "end", fill="#666"))
    return svg(left + width + 90, height, body)


def levels_figure() -> str:
    """Grille règle × nombre de répétitions, colorée par niveau de priorité."""
    first, second = ALERT_LEVEL_STEP_COUNTS
    columns = [(f"Moins de {first} fois", 1), (f"{first} à {second - 1} fois", first), (f"{second} fois et plus", second)]
    left, cell_w, cell_h, top = 230, 150, 44, 86
    width = left + cell_w * len(columns) + 30
    height = top + cell_h * len(RULE_LEVELS) + 96
    body = [text(20, 30, "Niveau de priorité des alertes selon les répétitions", 16, weight="bold"),
            text(20, 50, "Même règle et même utilisateur ; A2 compte les refus dans sa fenêtre de 120 s", 12, fill="#444")]
    for i, (label, _) in enumerate(columns):
        body.append(text(left + cell_w * i + cell_w / 2, top - 10, label, 12, "middle", "bold"))
    for j, rule in enumerate(RULE_LEVELS):
        y = top + cell_h * j
        name = RULE_NAMES.get(rule, rule)
        body.append(text(left - 12, y + cell_h / 2 + 5, name, 13, "end"))
        for i, (_, count) in enumerate(columns):
            # A2 ne se déclenche qu'à partir de 3 refus : la première colonne commence là.
            level = priority_level(rule, max(count, 3) if rule == "A2" else count)
            cx = left + cell_w * i
            body.append(f"<rect x='{cx + 2}' y='{y + 2}' width='{cell_w - 4}' height='{cell_h - 4}' "
                        f"rx='4' fill='{LEVEL_COLORS[level]}'/>")
            body.append(text(cx + cell_w / 2, y + cell_h / 2 + 5, LEVEL_LABELS[level], 13, "middle",
                             "bold", LEVEL_TEXT[level]))
    legend_y = height - 50
    lines = [
        "Gravité de départ : " + ", ".join(f"{r} {LEVEL_LABELS[RULES[r][1]].lower()}" for r in RULE_LEVELS)
        + ". A2 ne se déclenche qu'à partir de 3 refus.",
        "A3 est critique dès la première fois si une modification a eu lieu sans approbation.",
        "Seuils : backend/config.py (ALERT_LEVEL_STEP_COUNTS) ; justification : docs/alert-severity.md.",
    ]
    for k, line in enumerate(lines):
        body.append(text(20, legend_y + 16 * k, line, 11, fill="#444"))
    return svg(width, height, body)


def to_png(svg_path: Path) -> Path | None:
    """Copie PNG (2x) si PyMuPDF est disponible ; sinon rien, le SVG suffit."""
    try:
        import pymupdf
    except ImportError:
        return None
    png = svg_path.with_suffix(".png")
    with pymupdf.open(svg_path) as doc:
        doc[0].get_pixmap(matrix=pymupdf.Matrix(2, 2)).save(png)
    return png


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with LATENCY_CSV.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    for name, content in (("latence_par_configuration.svg", latency_figure(rows)),
                          ("niveaux_alertes.svg", levels_figure())):
        path = OUT / name
        path.write_text(content, encoding="utf-8")
        png = to_png(path)
        print(path.relative_to(ROOT), "+ PNG" if png else "(SVG seulement)")


if __name__ == "__main__":
    main()
