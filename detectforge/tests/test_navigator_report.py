"""Navigator layer + HTML dashboard generation."""
from __future__ import annotations

import json

from detectforge import attack, drift
from detectforge.navigator import build_layer, coverage_matrix, technique_scores
from detectforge.report import build_data, render_html
from detectforge.rules import ROOT, load_rules

CONTRACT = ROOT / "schemas" / "contract.json"


def test_layer_schema_and_scores(metrics):
    layer = build_layer(metrics)
    assert layer["domain"] == "enterprise-attack" and layer["versions"]["layer"] == "4.5"
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert ids == {t for m in metrics["rules"].values() for t in m["techniques"]}
    assert len(ids) >= 15
    assert all(0 <= t["score"] <= 100 and t["comment"] for t in layer["techniques"])
    assert all(attack.is_known(t) for t in ids)
    json.dumps(layer)  # serialisable


def test_blind_rules_zero_out_coverage(metrics):
    rules = load_rules()
    obs = drift.observe([])  # nothing arrives -> everything blind
    d = drift.check_all(rules, obs)
    scores = technique_scores(metrics, d)
    assert all(v["score"] == 0 for v in scores.values())
    layer = build_layer(metrics, d)
    assert all("BLIND" in t["comment"] for t in layer["techniques"])


def test_matrix_covers_every_tactic_and_marks_gaps(metrics):
    cols = coverage_matrix(metrics)
    assert [c["tactic"] for c in cols] == attack.TACTIC_IDS
    cells = [t for c in cols for t in c["techniques"]]
    assert any(t["score"] is None for t in cells), "gaps must be visible"
    assert any(t["score"] == 100 for t in cells)


def test_dashboard_is_self_contained(metrics, tmp_path):
    rules = load_rules()
    d = drift.check_all(rules, drift.load_observed(CONTRACT))
    data = build_data(metrics, d, [], rules, "schemas/contract.json")
    out = render_html(data, tmp_path / "dash.html")
    html = out.read_text()
    assert "<script src=" not in html and "<link " not in html  # no external assets
    payload = html.split("const D = ", 1)[1].split(";\nconst $", 1)[0]
    parsed = json.loads(payload.replace("<\\/", "</"))
    assert len(parsed["rules"]) == len(rules) and parsed["rules"][0]["queries"]["spl"]
