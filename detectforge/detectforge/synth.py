"""Deterministic fixture synthesis: hand-written attack variants + near-miss benign events + seeded noise."""
from __future__ import annotations

import datetime as dt
import json
import random
from pathlib import Path

from . import builders
from .rules import ROOT, load_rules
from .specs import SPECS

BASE = dt.datetime(2025, 3, 1, 8, 0, 0)
NOISE_PER_RULE = 20


def _stamp(events: list[dict], rng: random.Random, hosts: list[str]) -> list[dict]:
    out = []
    for i, ev in enumerate(events):
        ev = dict(ev)
        ev.setdefault("UtcTime", (BASE + dt.timedelta(seconds=37 * i)).strftime("%Y-%m-%d %H:%M:%S.000"))
        ev.setdefault("Computer", hosts[rng.randrange(len(hosts))])
        out.append(ev)
    return out


def _write(path: Path, events: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")


def build_fixtures(root: Path | None = None) -> dict[str, tuple[int, int]]:
    """Write fixtures/<rule>/positive.jsonl and negative.jsonl for every rule that has a spec."""
    root = Path(root) if root else ROOT
    counts: dict[str, tuple[int, int]] = {}
    for rule in load_rules(root):
        spec = SPECS.get(rule.stem)
        if spec is None:
            continue
        rng = random.Random(rule.stem)
        hosts = builders.WIN_HOSTS if rule.product == "windows" else builders.LNX_HOSTS
        gen = builders.NOISE[rule.logsource_key]
        noise = [gen(rng) for _ in range(NOISE_PER_RULE)]
        neg = list(spec["neg"]) + noise
        rng.shuffle(neg)
        pos = _stamp(list(spec["pos"]), rng, hosts)
        neg = _stamp(neg, rng, hosts)
        _write(rule.fixture_dir / "positive.jsonl", pos)
        _write(rule.fixture_dir / "negative.jsonl", neg)
        counts[rule.stem] = (len(pos), len(neg))
    return counts


if __name__ == "__main__":
    c = build_fixtures()
    print(f"wrote fixtures for {len(c)} rules")
