"""Tests of the report figures script (AG-53)."""
import csv
import xml.etree.ElementTree as ET

from tests.evaluation import figures


def rows():
    with figures.LATENCY_CSV.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def texts(svg: str) -> list[str]:
    root = ET.fromstring(svg)                       # also checks it is valid XML
    return [t.text for t in root.iter("{http://www.w3.org/2000/svg}text")]


def test_latency_figure_has_every_call_and_configuration():
    labels = texts(figures.latency_figure(rows()))
    for call in {r["call"] for r in rows()}:
        assert figures.CALL_LABELS[call] in labels
    for name in figures.CONFIG_LABELS.values():
        assert name in labels
    assert sum("(refus)" in label for label in labels) == 2   # only the denied cases


def test_levels_figure_follows_the_severity_code(monkeypatch):
    labels = texts(figures.levels_figure())
    assert labels.count("Critique") == 5 and labels.count("Moyen") == 3 and labels.count("Faible") == 1
    # Changing a rule in the code changes the figure: it is never copied by hand.
    monkeypatch.setitem(figures.RULE_LEVELS, "A4", ("medium", "medium"))
    assert texts(figures.levels_figure()).count("Moyen") == 5


def test_main_writes_the_svg_files(tmp_path, monkeypatch):
    monkeypatch.setattr(figures, "OUT", tmp_path)
    monkeypatch.setattr(figures, "to_png", lambda path: None)
    monkeypatch.setattr(figures, "ROOT", tmp_path)
    figures.main()
    assert {p.name for p in tmp_path.iterdir()} == {"latence_par_configuration.svg", "niveaux_alertes.svg"}
