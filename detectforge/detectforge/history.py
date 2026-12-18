"""Trend over commits: re-evaluate the rules + fixtures of the last N commits with the current engine."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .evaluate import evaluate_all, git_info
from .regress import evaluate_ref
from .rules import ROOT


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True).stdout.strip()


def _entry(metrics: dict, sha: str, short: str, date: str, subject: str) -> dict:
    return {
        "sha": sha, "short": short, "date": date, "subject": subject,
        "summary": metrics["summary"],
        "rules": {rid: {k: m[k] for k in ("stem", "precision", "recall", "f1", "fpr")}
                  for rid, m in metrics["rules"].items()},
    }


def build_history(root: Path | None = None, commits: int = 15, cache: Path | None = None,
                  current: dict | None = None) -> list[dict]:
    root = Path(root) if root else ROOT
    cache_data: dict[str, dict] = {}
    if cache and cache.exists():
        cache_data = {e["sha"]: e for e in json.loads(cache.read_text())}
    shas = [s for s in _git(root, "rev-list", "--reverse", f"--max-count={commits}", "HEAD").splitlines() if s]
    out: list[dict] = []
    for sha in shas:
        if sha in cache_data:
            out.append(cache_data[sha])
            continue
        m = evaluate_ref(sha, root)
        date = _git(root, "show", "-s", "--format=%cI", sha)
        subject = _git(root, "show", "-s", "--format=%s", sha)
        out.append(_entry(m, sha, sha[:7], date, subject))
    if current is not None and git_info(root)["dirty"]:
        out.append(_entry(current, "worktree", "worktree", current["generated_at"], "uncommitted working tree"))
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps([e for e in out if e["sha"] != "worktree"], indent=1))
    return out
