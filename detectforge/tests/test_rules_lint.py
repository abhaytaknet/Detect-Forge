"""Policy tests: every rule is valid Sigma, fully documented, ATT&CK-tagged and has fixtures."""
from __future__ import annotations

import pytest

from detectforge import attack
from detectforge.lint import lint_all
from detectforge.rules import load_rules

RULES = load_rules()
IDS = [r.stem for r in RULES]


def test_library_size_and_coverage(cfg):
    assert len(RULES) >= cfg["library"]["min_rules"]
    techniques = {t for r in RULES for t in r.techniques}
    assert len(techniques) >= cfg["library"]["min_techniques"], techniques
    assert {r.platform for r in RULES} == {"windows", "linux"}


def test_ids_unique():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))


def test_lint_has_no_errors():
    issues, n = lint_all()
    errors = [str(i) for i in issues if i.severity == "error"]
    assert n >= 40
    assert not errors, "\n".join(errors)


@pytest.mark.parametrize("rule", RULES, ids=IDS)
def test_rule_metadata(rule):
    assert rule.techniques, "needs an attack.tXXXX tag"
    assert all(attack.is_known(t) for t in rule.techniques)
    assert rule.level in {"low", "medium", "high", "critical", "informational"}
    assert rule.falsepositives and not any(f.lower() == "unknown" for f in rule.falsepositives)
    assert rule.data_source
    assert rule.fields, "rule must reference at least one field"


@pytest.mark.parametrize("rule", RULES, ids=IDS)
def test_rule_has_linked_fixtures(rule, cfg):
    pos, neg = rule.fixture_files("positive"), rule.fixture_files("negative")
    assert pos and neg, f"{rule.stem} lacks positive/negative fixtures"
    n_pos = sum(1 for f in pos for l in f.read_text().splitlines() if l.strip())
    n_neg = sum(1 for f in neg for l in f.read_text().splitlines() if l.strip())
    assert n_pos >= cfg["gates"]["min_positive_events"]
    assert n_neg >= cfg["gates"]["min_negative_events"]


def test_lint_flags_missing_fixtures(tmp_path):
    """The CI gate must really fail when a rule has no fixtures."""
    import shutil
    from detectforge.rules import ROOT
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    shutil.copytree(ROOT / "fixtures", tmp_path / "fixtures")
    shutil.copy(ROOT / "detectforge.yml", tmp_path / "detectforge.yml")
    shutil.rmtree(tmp_path / "fixtures" / "win_proc_net_user_add")
    issues, _ = lint_all(tmp_path)
    codes = {(i.rule, i.code) for i in issues if i.severity == "error"}
    assert ("win_proc_net_user_add", "fixture-positive") in codes
    assert ("win_proc_net_user_add", "fixture-negative") in codes
