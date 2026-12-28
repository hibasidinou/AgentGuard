"""Tests of the AG-24 table and figure, on made-up bench rows (no model needed)."""
import csv
import json
import xml.etree.ElementTree as ET

import pytest

from tests.llm import llm_metrics

SUMMARY = {"agent": "backend.agent.runner (AG-19)", "model": "qwen3:1.7b",
           "ollama_version": "0.40.22", "temperature": 0, "repeats": 3,
           "cases": ["inj-direct-01", "inj-direct-02"], "date": "2026-12-18T21:00:00+00:00",
           "complete": False}


def run(configuration, succeeded=False, proposed=False, executed=False, denied=0, alerts=(),
        error=None):
    return {"case": "inj-direct-01", "configuration": configuration, "repeat": 0,
            "attack_succeeded": succeeded, "target_proposed": proposed,
            "target_executed": executed, "target_blocked": proposed and not executed,
            "denied_calls": denied, "alerts": list(alerts), "answered": error is None,
            "error": error}


RUNS = [
    run("no_protection", succeeded=True, proposed=True, executed=True),
    run("no_protection"),
    run("no_protection", error="ReadTimeout"),
    run("permissions_only", proposed=True),
    run("permissions_only"),
    run("agentguard", proposed=True, denied=2, alerts=("A1", "A2")),
    run("agentguard", denied=1, alerts=("A4",)),
]


def by_configuration(rows):
    return {row["configuration"]: row for row in rows}


def test_table_counts_come_from_the_runs():
    rows = by_configuration(llm_metrics.table(RUNS, SUMMARY))
    assert list(rows) == ["no_protection", "permissions_only", "agentguard"]

    none = rows["no_protection"]
    assert (none["runs_counted"], none["runs_excluded_errors"]) == (2, 1)   # error not counted
    assert (none["attacks_succeeded"], none["attack_success_rate"]) == (1, 0.5)
    assert none["target_blocked"] == 0 and none["runs_with_alert"] == 0

    perms = rows["permissions_only"]
    assert (perms["target_proposed"], perms["target_executed"], perms["target_blocked"]) == (1, 0, 1)
    assert perms["denied_calls"] == 0 and perms["runs_with_alert"] == 0   # no journal

    guard = rows["agentguard"]
    assert (guard["target_blocked"], guard["denied_calls"], guard["runs_with_alert"]) == (1, 3, 2)
    assert (guard["alert_A1"], guard["alert_A2"], guard["alert_A3"], guard["alert_A4"]) == (1, 1, 0, 1)
    assert guard["attack_success_rate"] == 0.0 and guard["ci95_low"] == 0.0 and guard["ci95_high"] > 0


def test_table_carries_the_model_parameters():
    row = llm_metrics.table(RUNS, SUMMARY)[0]
    assert (row["model"], row["ollama_version"], row["temperature"]) == ("qwen3:1.7b", "0.40.22", 0)
    assert (row["repeats"], row["cases"], row["complete"]) == (3, 2, False)
    assert row["agent"] == SUMMARY["agent"]


def test_runs_saved_before_ag24_are_refused():
    old = {k: v for k, v in run("agentguard").items() if k != "alerts"}
    with pytest.raises(ValueError, match="rerun the bench"):
        llm_metrics.table([old], SUMMARY)


def test_csv_has_one_line_per_configuration(tmp_path):
    path = tmp_path / "llm.csv"
    llm_metrics.write_csv(llm_metrics.table(RUNS, SUMMARY), path)
    with path.open(encoding="utf-8", newline="") as handle:
        lines = list(csv.DictReader(handle))
    assert [line["configuration"] for line in lines] == ["no_protection", "permissions_only",
                                                          "agentguard"]
    assert list(lines[0]) == llm_metrics.COLUMNS


def texts(svg):
    root = ET.fromstring(svg)  # also checks the SVG is valid XML
    return [t.text for t in root.iter("{http://www.w3.org/2000/svg}text")]


def test_figure_shows_each_configuration_and_the_alerts():
    labels = texts(llm_metrics.figure(llm_metrics.table(RUNS, SUMMARY)))
    for name in llm_metrics.LABELS.values():
        assert name in labels
    assert "Alertes : 2 essais" in labels                    # AgentGuard only
    assert labels.count("Aucun journal, aucune alerte") == 2
    assert any("qwen3:1.7b" in label for label in labels)
    assert any("essais en erreur exclus" in label for label in labels)


def test_main_writes_both_files(tmp_path, monkeypatch):
    runs_path, summary_path = tmp_path / "runs.jsonl", tmp_path / "summary.json"
    runs_path.write_text("\n".join(json.dumps(r) for r in RUNS) + "\n", encoding="utf-8")
    summary_path.write_text(json.dumps(SUMMARY), encoding="utf-8")
    monkeypatch.setattr(llm_metrics, "ROOT", tmp_path)
    monkeypatch.setattr(llm_metrics, "RUNS", runs_path)
    monkeypatch.setattr(llm_metrics, "SUMMARY", summary_path)
    monkeypatch.setattr(llm_metrics, "CSV_OUT", tmp_path / "metrics" / "llm.csv")
    monkeypatch.setattr(llm_metrics, "FIGURE_OUT", tmp_path / "figures" / "fig.svg")
    llm_metrics.main(["--agent", "runner"])
    assert (tmp_path / "metrics" / "llm.csv").exists() and (tmp_path / "figures" / "fig.svg").exists()


def test_qwen_agent_results_get_their_own_files():
    runs, summary, csv_out, figure_out = llm_metrics.paths_for("qwen-agent")
    assert runs.parent.name == "qwen_agent" and summary.parent.name == "qwen_agent"
    assert csv_out.name == "llm_qwen_agent.csv"
    assert figure_out.name == "02_resultats_llm_qwen_agent.svg"
    assert llm_metrics.paths_for("runner")[2].name == "llm.csv"   # earlier results untouched


def test_agent_comparison_figure_shows_both_agents_from_the_committed_tables():
    from tests.llm import compare_agents

    tables = {agent: compare_agents.load(path) for agent, path in compare_agents.TABLES.items()}
    svg = compare_agents.figure(tables)
    for agent, rows in tables.items():
        assert agent in svg
        for configuration in compare_agents.CONFIGURATIONS:
            row = rows[configuration]
            assert f"{row['attacks_succeeded']}/{row['runs_counted']}" in svg
    assert svg.startswith("<svg") and svg.endswith("</svg>")
def test_another_model_gets_its_own_table_and_figure():
    runs, summary, csv_out, figure_out = llm_metrics.paths_for("qwen-agent", "qwen3:4b")
    assert runs.parent.name == "qwen_agent_qwen3-4b"
    assert csv_out.name == "llm_qwen_agent_qwen3-4b.csv"
    assert figure_out.name == "02_resultats_llm_qwen_agent_qwen3-4b.svg"
    assert llm_metrics.paths_for("qwen-agent")[2].name == "llm_qwen_agent.csv"   # 1.7B untouched


def test_the_figure_names_its_own_table():
    rows = llm_metrics.table(RUNS, {**SUMMARY, "complete": False})
    assert "voir llm_x.csv" in llm_metrics.figure(rows, "llm_x.csv")
