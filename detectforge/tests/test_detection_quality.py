"""Per-rule precision / recall / false-positive-rate gates measured on the fixtures."""
from __future__ import annotations

import pytest

from detectforge.rules import load_rules

STEMS = [r.stem for r in load_rules()]


def _by_stem(metrics, stem):
    return next(m for m in metrics["rules"].values() if m["stem"] == stem)


@pytest.mark.parametrize("stem", STEMS)
def test_rule_quality(stem, metrics, cfg):
    m, g = _by_stem(metrics, stem), cfg["gates"]
    ctx = f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']}"
    assert m["recall"] >= g["min_recall"], f"recall {m['recall']} ({ctx}) missed={m['missed_examples'][:1]}"
    assert m["precision"] >= g["min_precision"], f"precision {m['precision']} ({ctx}) fp={m['fp_examples'][:1]}"
    assert m["fpr"] <= g["max_fpr"], f"FPR {m['fpr']} ({ctx})"
    assert m["corpus_fp"] <= g["max_corpus_fp"], f"hits on other rules' benign data: {m['corpus_fp_examples'][:1]}"


def test_fixture_corpus_size(metrics):
    s = metrics["summary"]
    assert s["rules"] >= 40
    assert s["positives"] >= 120 and s["negatives"] >= 800


def test_a_broken_rule_is_caught(tmp_path, cfg):
    """Mutation check: widening a rule must fail the gates (proves the negatives have teeth)."""
    import shutil
    from detectforge.evaluate import evaluate_all, gate_failures
    from detectforge.rules import ROOT
    for d in ("rules", "fixtures"):
        shutil.copytree(ROOT / d, tmp_path / d)
    shutil.copy(ROOT / "detectforge.yml", tmp_path / "detectforge.yml")
    p = tmp_path / "rules/windows/win_proc_net_user_add.yml"
    p.write_text(p.read_text().replace("      - ' /add'\n", "      - ' /add'\n").replace(
        "CommandLine|contains|all:\n      - ' user '\n      - ' /add'", "CommandLine|contains: ' user '"))
    bad = gate_failures(evaluate_all(tmp_path), cfg)
    assert any("win_proc_net_user_add" in b and "precision" in b for b in bad), bad
