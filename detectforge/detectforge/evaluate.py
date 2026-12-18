"""Per-rule precision / recall / FPR measurement on the fixtures, using the local backend."""
from __future__ import annotations

import datetime as dt
import json
import subprocess
from pathlib import Path
from typing import Any

from . import attack
from .localbackend import LocalEngine
from .rules import Rule, load_config, load_rules, ROOT


def load_jsonl(paths: list[Path] | Path) -> list[dict[str, Any]]:
    if isinstance(paths, Path):
        paths = [paths]
    events: list[dict[str, Any]] = []
    for p in paths:
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(json.loads(line))
    return events


def _ratio(num: float, den: float, default: float) -> float:
    return round(num / den, 4) if den else default


def evaluate_rule(rule: Rule) -> dict:
    pos = load_jsonl(rule.fixture_files("positive"))
    neg = load_jsonl(rule.fixture_files("negative"))
    engine = LocalEngine(pos + neg)
    try:
        hits = set(engine.match(rule))
    finally:
        engine.close()
    n_pos = len(pos)
    tp_ids = {i for i in hits if i < n_pos}
    fp_ids = {i for i in hits if i >= n_pos}
    tp, fp = len(tp_ids), len(fp_ids)
    fn, tn = n_pos - tp, len(neg) - fp
    precision = _ratio(tp, tp + fp, 0.0)
    recall = _ratio(tp, tp + fn, 0.0)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0
    return {
        "id": rule.id,
        "stem": rule.stem,
        "title": rule.title,
        "level": rule.level,
        "platform": rule.platform,
        "logsource": rule.logsource_key,
        "techniques": rule.techniques,
        "tactics": rule.tactics,
        "data_source": rule.data_source,
        "falsepositives": rule.falsepositives,
        "fields": sorted(rule.fields),
        "rule_hash": rule.rule_hash,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "positives": n_pos, "negatives": len(neg),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": _ratio(fp, fp + tn, 0.0),
        "missed_examples": [pos[i] for i in range(n_pos) if i not in tp_ids][:3],
        "fp_examples": [neg[i - n_pos] for i in sorted(fp_ids)][:3],
    }


def corpus_false_positives(rules: list[Rule]) -> dict[str, dict]:
    """Run every rule over the pooled benign fixtures of all *other* rules (same logsource only).

    Surfaces rules that are too broad even though they pass their own negative fixture.
    """
    events: list[dict] = []
    owner: list[str] = []
    for r in rules:
        for e in load_jsonl(r.fixture_files("negative")):
            events.append(e)
            owner.append(r.stem)
    engine = LocalEngine(events)
    out: dict[str, dict] = {}
    try:
        for r in rules:
            hits = [i for i in engine.match(r) if owner[i] != r.stem]
            out[r.stem] = {
                "corpus_fp": len(hits),
                "corpus_size": sum(1 for o in owner if o != r.stem),
                "corpus_fp_examples": [events[i] for i in hits[:2]],
            }
    finally:
        engine.close()
    return out


def git_info(root: Path) -> dict:
    def run(*args: str) -> str:
        try:
            return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=True).stdout.strip()
        except Exception:  # noqa: BLE001
            return ""
    sha = run("rev-parse", "HEAD")
    return {
        "commit": sha,
        "short": sha[:7] if sha else "worktree",
        "subject": run("log", "-1", "--pretty=%s"),
        "dirty": bool(run("status", "--porcelain", "--", "rules", "fixtures")),
    }


def summarize(per_rule: dict[str, dict]) -> dict:
    vals = list(per_rule.values())
    n = len(vals) or 1
    techs = {t for v in vals for t in v["techniques"]}
    parents = {attack.parent_of(t) for t in techs}
    tp = sum(v["tp"] for v in vals); fp = sum(v["fp"] for v in vals)
    fn = sum(v["fn"] for v in vals); tn = sum(v["tn"] for v in vals)
    return {
        "rules": len(vals),
        "techniques": len(techs),
        "parent_techniques": len(parents),
        "positives": sum(v["positives"] for v in vals),
        "negatives": sum(v["negatives"] for v in vals),
        "mean_precision": round(sum(v["precision"] for v in vals) / n, 4),
        "mean_recall": round(sum(v["recall"] for v in vals) / n, 4),
        "mean_f1": round(sum(v["f1"] for v in vals) / n, 4),
        "micro_precision": _ratio(tp, tp + fp, 0.0),
        "micro_recall": _ratio(tp, tp + fn, 0.0),
        "micro_fpr": _ratio(fp, fp + tn, 0.0),
        "corpus_fp": sum(v.get("corpus_fp", 0) for v in vals),
        "windows_rules": sum(1 for v in vals if v["platform"] == "windows"),
        "linux_rules": sum(1 for v in vals if v["platform"] == "linux"),
    }


def evaluate_all(root: Path | None = None) -> dict:
    root = Path(root) if root else ROOT
    rules = load_rules(root)
    corpus = corpus_false_positives(rules) if rules else {}
    per_rule: dict[str, dict] = {}
    for r in rules:
        m = evaluate_rule(r)
        m.update(corpus.get(r.stem, {"corpus_fp": 0, "corpus_size": 0, "corpus_fp_examples": []}))
        per_rule[r.id] = m
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "git": git_info(root),
        "summary": summarize(per_rule),
        "rules": per_rule,
    }


def gate_failures(metrics: dict, cfg: dict | None = None) -> list[str]:
    """Absolute quality gates from detectforge.yml (independent of any baseline)."""
    cfg = cfg or load_config()
    g = cfg["gates"]
    bad: list[str] = []
    for m in metrics["rules"].values():
        s = m["stem"]
        if m["precision"] < g["min_precision"]:
            bad.append(f"{s}: precision {m['precision']:.2f} < {g['min_precision']}")
        if m["recall"] < g["min_recall"]:
            bad.append(f"{s}: recall {m['recall']:.2f} < {g['min_recall']}")
        if m["fpr"] > g["max_fpr"]:
            bad.append(f"{s}: FPR {m['fpr']:.3f} > {g['max_fpr']}")
        if m.get("corpus_fp", 0) > g["max_corpus_fp"]:
            bad.append(f"{s}: {m['corpus_fp']} hits on other rules' benign fixtures (max {g['max_corpus_fp']})")
    return bad
