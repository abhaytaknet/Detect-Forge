"""Regression detection between commits: compare per-rule metrics of HEAD vs a base commit."""
from __future__ import annotations

import io
import json
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path

from .evaluate import evaluate_all, git_info, summarize
from .rules import ROOT, load_config


@dataclass
class Finding:
    severity: str  # error | warning | info
    rule: str
    kind: str
    message: str

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.rule}: {self.kind} - {self.message}"


def compare(base: dict, head: dict, cfg: dict | None = None) -> list[Finding]:
    """Compare two metrics documents (as produced by evaluate_all)."""
    cfg = cfg or load_config()
    tol = cfg["regression"]["tolerance"]
    ftol = cfg["regression"]["fpr_tolerance"]
    out: list[Finding] = []
    b_rules, h_rules = base["rules"], head["rules"]
    for rid, b in b_rules.items():
        h = h_rules.get(rid)
        name = b["stem"]
        if h is None:
            out.append(Finding("warning", name, "rule-removed", "rule no longer present - ATT&CK coverage may shrink"))
            continue
        if h["recall"] < b["recall"] - tol - 1e-9:
            out.append(Finding("error", name, "recall-drop", f"recall {b['recall']:.3f} -> {h['recall']:.3f}"))
        if h["precision"] < b["precision"] - tol - 1e-9:
            out.append(Finding("error", name, "precision-drop", f"precision {b['precision']:.3f} -> {h['precision']:.3f}"))
        if h["fpr"] > b["fpr"] + ftol + 1e-9:
            out.append(Finding("error", name, "fpr-increase", f"FPR {b['fpr']:.3f} -> {h['fpr']:.3f}"))
        if h.get("corpus_fp", 0) > b.get("corpus_fp", 0):
            out.append(Finding("error", name, "corpus-fp-increase",
                               f"hits on other rules' benign data {b.get('corpus_fp', 0)} -> {h['corpus_fp']}"))
        # Weakening the tests is how regressions hide: shrinking fixtures must be explicit.
        for key, label in (("positives", "positive"), ("negatives", "negative")):
            if h[key] < b[key]:
                out.append(Finding("error", name, "fixture-weakened", f"{label} events {b[key]} -> {h[key]}"))
        if h["rule_hash"] != b["rule_hash"] and (h["precision"], h["recall"]) == (b["precision"], b["recall"]):
            out.append(Finding("info", name, "rule-changed", "rule modified, metrics unchanged"))
    for rid, h in h_rules.items():
        if rid not in b_rules:
            out.append(Finding("info", h["stem"], "rule-added", f"new rule P={h['precision']:.2f} R={h['recall']:.2f}"))
    return out


def has_errors(findings: list[Finding]) -> bool:
    return any(f.severity == "error" for f in findings)


def evaluate_ref(ref: str, root: Path | None = None) -> dict:
    """Metrics for the rules + fixtures as they were at git revision *ref* (current engine)."""
    root = Path(root) if root else ROOT
    proc = subprocess.run(["git", "archive", "--format=tar", ref, "rules", "fixtures"], cwd=root,
                          capture_output=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_p = Path(tmp)
        if proc.returncode == 0:
            with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tf:
                if hasattr(tarfile, "data_filter"):  # Python >= 3.11.4 / 3.12: safe extraction filter
                    tf.extractall(tmp_p, filter="data")
                else:
                    tf.extractall(tmp_p)  # archive comes from our own repo via `git archive`
        (tmp_p / "rules").mkdir(exist_ok=True)
        (tmp_p / "fixtures").mkdir(exist_ok=True)
        cfg_src = root / "detectforge.yml"
        (tmp_p / "detectforge.yml").write_text(cfg_src.read_text())
        m = evaluate_all(tmp_p)
    sha = subprocess.run(["git", "rev-parse", ref], cwd=root, capture_output=True, text=True).stdout.strip()
    m["git"] = {"commit": sha, "short": sha[:7], "ref": ref, "subject": "", "dirty": False}
    return m


def findings_json(findings: list[Finding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)
