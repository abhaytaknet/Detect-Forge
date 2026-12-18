#!/usr/bin/env python3
"""Download public attack datasets and/or synthesize fixtures, then (optionally) evaluate the rules on them.

  python scripts/fetch_datasets.py --synthesize            # regenerate fixtures/ (offline, deterministic)
  python scripts/fetch_datasets.py --download --evaluate   # fetch EVTX-ATTACK-SAMPLES + Mordor, run rules on them
  python scripts/fetch_datasets.py --evaluate --offline    # reuse the local cache in datasets/

Sources (public, MIT/GPL-3 licensed research data - used in a lab only, never redistributed here):
  https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
  https://github.com/OTRF/Security-Datasets   (Mordor)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detectforge import datasets  # noqa: E402
from detectforge.rules import load_rules  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--download", action="store_true", help="download the curated sample list in detectforge/datasets.py")
    ap.add_argument("--synthesize", action="store_true", help="regenerate the synthetic fixtures under fixtures/")
    ap.add_argument("--evaluate", action="store_true", help="run every Windows rule on the downloaded/normalised data")
    ap.add_argument("--offline", action="store_true", help="never touch the network; use datasets/raw cache only")
    ap.add_argument("--dest", default=str(ROOT / "datasets"))
    ap.add_argument("--out", default=str(ROOT / "reports" / "dataset_eval.json"))
    a = ap.parse_args()
    dest = Path(a.dest)

    if a.synthesize:
        from detectforge.synth import build_fixtures
        c = build_fixtures()
        print(f"synthesized fixtures for {len(c)} rules ({sum(p for p, _ in c.values())} attack / {sum(n for _, n in c.values())} benign events)")

    files: list[tuple[dict, Path]] = []
    for entry in datasets.MANIFEST:
        cached = dest / "raw" / datasets.local_name(entry)
        if a.download and not a.offline:
            try:
                cached = datasets.download(entry, dest)
                print(f"downloaded {entry['src']}:{entry['path']} ({cached.stat().st_size // 1024} KiB)")
            except Exception as exc:  # noqa: BLE001 - keep going, report at the end
                print(f"  ! could not download {entry['path']}: {exc}")
        if cached.exists():
            files.append((entry, cached))

    if not a.evaluate:
        return 0
    if not files:
        print("no datasets available - run with --download first (needs internet)")
        return 1

    rules = load_rules()
    report, confirmed, expected_total = [], 0, 0
    (dest / "normalized").mkdir(parents=True, exist_ok=True)
    for entry, path in files:
        events = datasets.load_events(path, entry)
        with (dest / "normalized" / (datasets.local_name(entry) + ".jsonl")).open("w") as fh:
            for e in events:
                fh.write(json.dumps(e) + "\n")
        fired = datasets.evaluate_dataset(events, rules)
        exp = entry["expect"]
        ok = [s for s in exp if s in fired]
        confirmed += len(ok)
        expected_total += len(exp)
        report.append({"dataset": f"{entry['src']}:{entry['path']}", "events": len(events), "expected": exp,
                       "expected_confirmed": ok, "expected_missed": [s for s in exp if s not in fired],
                       "fired": {s: v["hits"] for s, v in fired.items()}, "note": entry.get("note", "")})
        flag = "OK  " if exp and len(ok) == len(exp) else ("MISS" if exp else "gap ")
        print(f"{flag} {entry['src']:6} {entry['path'][:70]:70} events={len(events):6d} fired={sorted(fired)}")
    summary = {"datasets": len(report), "expectations": expected_total, "confirmed": confirmed,
               "real_data_recall": round(confirmed / expected_total, 3) if expected_total else None}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"summary": summary, "datasets": report}, indent=2))
    print(f"\nreal-data check: {confirmed}/{expected_total} expected detections confirmed on {len(report)} public samples -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
