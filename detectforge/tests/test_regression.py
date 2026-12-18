"""Regression detection between commits: unit tests for compare() and a real git integration test."""
from __future__ import annotations

import copy
import shutil
import subprocess
from pathlib import Path

import pytest

from detectforge.evaluate import evaluate_all
from detectforge.regress import compare, evaluate_ref, has_errors
from detectforge.rules import ROOT

STEM = "win_proc_net_user_add"


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path) -> Path:
    for d in ("rules", "fixtures"):
        shutil.copytree(ROOT / d, tmp_path / d)
    shutil.copy(ROOT / "detectforge.yml", tmp_path / "detectforge.yml")
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def _kinds(findings):
    return {(f.severity, f.kind) for f in findings}


def test_identical_metrics_have_no_errors(metrics):
    assert not has_errors(compare(metrics, copy.deepcopy(metrics)))


def test_unit_precision_recall_fpr_and_fixture_drops(metrics):
    head = copy.deepcopy(metrics)
    rid = next(k for k, v in head["rules"].items() if v["stem"] == STEM)
    r = head["rules"][rid]
    r.update(precision=0.8, recall=0.5, fpr=0.2, positives=r["positives"] - 1, corpus_fp=2)
    kinds = _kinds(compare(metrics, head))
    assert {("error", "precision-drop"), ("error", "recall-drop"), ("error", "fpr-increase"),
            ("error", "fixture-weakened"), ("error", "corpus-fp-increase")} <= kinds


def test_removed_rule_is_a_warning_new_rule_is_info(metrics):
    head = copy.deepcopy(metrics)
    rid = next(iter(head["rules"]))
    removed = head["rules"].pop(rid)
    head["rules"]["new-id"] = {**removed, "stem": "win_new_rule"}
    kinds = _kinds(compare(metrics, head))
    assert ("warning", "rule-removed") in kinds and ("info", "rule-added") in kinds
    assert not has_errors(compare(metrics, head))


def test_git_regression_precision_drop_between_commits(repo):
    p = repo / "rules/windows" / f"{STEM}.yml"
    p.write_text(p.read_text().replace("CommandLine|contains|all:\n      - ' user '\n      - ' /add'",
                                       "CommandLine|contains: ' user '"))
    base, head = evaluate_ref("HEAD", repo), evaluate_all(repo)
    findings = compare(base, head)
    assert ("error", "precision-drop") in _kinds(findings)
    assert has_errors(findings)


def test_git_regression_recall_drop_between_commits(repo):
    p = repo / "rules/windows" / f"{STEM}.yml"
    p.write_text(p.read_text().replace("' /add'", "' /addx'"))
    findings = compare(evaluate_ref("HEAD", repo), evaluate_all(repo))
    assert ("error", "recall-drop") in _kinds(findings)


def test_git_weakening_fixtures_is_flagged(repo):
    f = repo / "fixtures" / STEM / "positive.jsonl"
    lines = f.read_text().splitlines()
    f.write_text("\n".join(lines[:-1]) + "\n")
    findings = compare(evaluate_ref("HEAD", repo), evaluate_all(repo))
    assert ("error", "fixture-weakened") in _kinds(findings)


def test_git_unchanged_commit_passes(repo):
    assert not has_errors(compare(evaluate_ref("HEAD", repo), evaluate_all(repo)))


def test_evaluate_ref_before_rules_existed(repo):
    _git(repo, "checkout", "-q", "--orphan", "empty")
    _git(repo, "rm", "-rq", "--cached", ".")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "empty")
    m = evaluate_ref("HEAD", repo)
    assert m["summary"]["rules"] == 0
