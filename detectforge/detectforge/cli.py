"""DetectForge command line: lint | convert | synth | evaluate | regress | drift | schema | navigator | history | report | all."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import drift as driftmod
from .convert import convert_all
from .evaluate import evaluate_all, gate_failures
from .history import build_history
from .lint import lint_all
from .navigator import build_layer
from .regress import compare, evaluate_ref, has_errors
from .report import build_data, render_html
from .rules import ROOT, load_config, load_rules

REPORTS = ROOT / "reports"
CONTRACT = ROOT / "schemas" / "contract.json"


def _dump(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False))


def _table(metrics: dict) -> str:
    lines = [f"{'rule':46} {'prec':>5} {'rec':>5} {'f1':>5} {'fpr':>5} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'cFP':>3}"]
    for m in sorted(metrics["rules"].values(), key=lambda x: x["stem"]):
        lines.append(f"{m['stem']:46} {m['precision']:5.2f} {m['recall']:5.2f} {m['f1']:5.2f} {m['fpr']:5.2f} "
                     f"{m['tp']:3d} {m['fp']:3d} {m['fn']:3d} {m['tn']:3d} {m['corpus_fp']:3d}")
    s = metrics["summary"]
    lines.append(f"\n{s['rules']} rules | {s['techniques']} techniques | mean P={s['mean_precision']:.3f} "
                 f"R={s['mean_recall']:.3f} F1={s['mean_f1']:.3f} | micro FPR={s['micro_fpr']:.3f} | "
                 f"{s['positives']} attack + {s['negatives']} benign events")
    return "\n".join(lines)


def _parse_renames(spec: str | None) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for part in filter(None, (spec or "").split(",")):
        a, _, b = part.partition("=")
        out[a.strip()] = b.strip() or None
    return out


# ------------------------------------------------------------------------- commands
def cmd_lint(a) -> int:
    issues, n = lint_all()
    for i in issues:
        print(i)
    errors = [i for i in issues if i.severity == "error"]
    print(f"lint: {n} rules, {len(errors)} errors, {len(issues) - len(errors)} warnings")
    return 1 if errors else 0


def cmd_convert(a) -> int:
    out = Path(a.out)
    summary = convert_all(load_rules(), out)
    bad = {k: v for k, v in summary["failed"].items() if v}
    for target, stems in bad.items():
        for s in stems:
            print(f"convert FAILED [{target}] {s}: {summary['results'][s][target]['error']}")
    print(f"convert: {summary['rules']} rules -> SPL, EQL, SQL in {out}  ({'OK' if not bad else 'FAILURES'})")
    return 1 if bad else 0


def cmd_synth(a) -> int:
    from .synth import build_fixtures
    c = build_fixtures()
    print(f"synth: wrote fixtures for {len(c)} rules ({sum(p for p, _ in c.values())} attack / {sum(n for _, n in c.values())} benign events)")
    return 0


def cmd_evaluate(a) -> int:
    metrics = evaluate_all()
    _dump(Path(a.out), metrics)
    print(_table(metrics))
    bad = gate_failures(metrics)
    for b in bad:
        print("GATE FAIL:", b)
    return 1 if (bad and a.gate) else 0


def cmd_regress(a) -> int:
    head = evaluate_all()
    if a.baseline:
        base = json.loads(Path(a.baseline).read_text())
        label = a.baseline
    else:
        ref = a.base_ref or _default_base()
        base, label = evaluate_ref(ref), ref
    findings = compare(base, head)
    for f in findings:
        print(f)
    errs = sum(1 for f in findings if f.severity == "error")
    md = [f"### DetectForge regression check vs `{label}`", ""]
    md += [f"- **{f.severity.upper()}** `{f.rule}` {f.kind}: {f.message}" for f in findings] or ["- no changes"]
    md.append(f"\n{'FAILED' if errs else 'PASSED'}: {errs} regression(s)")
    out = REPORTS / "regression.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(md) + "\n")
    print(f"regress vs {label}: {errs} regression(s) -> {'FAIL' if errs else 'PASS'}")
    return 1 if has_errors(findings) else 0


def _default_base() -> str:
    for ref in ("origin/main", "main", "HEAD~1"):
        if subprocess.run(["git", "rev-parse", "--verify", "-q", ref], cwd=ROOT, capture_output=True).returncode == 0:
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
            tgt = subprocess.run(["git", "rev-parse", ref], cwd=ROOT, capture_output=True, text=True).stdout.strip()
            if tgt != head or ref == "HEAD~1":
                return ref
    return "HEAD"


def cmd_schema(a) -> int:
    observed = driftmod.load_observed(Path(a.logs))
    _dump(Path(a.out), observed)
    n = sum(len(v["fields"]) for v in observed["logsources"].values())
    print(f"schema: contract with {len(observed['logsources'])} log sources / {n} fields -> {a.out}")
    return 0


def cmd_drift(a) -> int:
    src = Path(a.logs or a.schema or CONTRACT)
    observed = driftmod.load_observed(src)
    renames = _parse_renames(a.simulate)
    if renames:  # apply the simulated upstream change to the observed schema itself
        events = []
        for key, e in observed["logsources"].items():
            p, c, s = key.split("/")
            ev = {"_product": p, **({"_category": c} if c != "-" else {}), **({"_service": s} if s != "-" else {})}
            for f, cnt in e["fields"].items():
                ev[f] = "x"
            events += [dict(ev) for _ in range(max(1, min(e["events"], 3)))]
        observed = driftmod.observe(driftmod.apply_renames(events, renames))
    res = driftmod.check_all(load_rules(), observed, renames or None)
    _dump(Path(a.out), {**res, "source": str(src)})
    s = res["summary"]
    for r in res["rules"].values():
        if r["status"] != "ok":
            extra = f" replay_recall={r['replay_recall']}" if "replay_recall" in r else ""
            sug = "; ".join(f"{f}->{c[0]['field']}" for f, c in r["suggestions"].items())
            print(f"{r['status'].upper():9} {r['rule']:46} missing={r['missing']}{extra}" + (f"  suggest: {sug}" if sug else ""))
    print(f"drift: {s['blind']} blind, {s['degraded']} degraded, {s['ok']} ok (of {s['rules']}) from {src}")
    return 1 if (a.fail_on_blind and s["blind"]) else 0


def cmd_navigator(a) -> int:
    metrics = evaluate_all()
    drift = driftmod.check_all(load_rules(), driftmod.load_observed(CONTRACT)) if CONTRACT.exists() else None
    layer = build_layer(metrics, drift)
    _dump(Path(a.out), layer)
    print(f"navigator: {len(layer['techniques'])} techniques -> {a.out}")
    return 0


def cmd_history(a) -> int:
    h = build_history(commits=a.commits, cache=REPORTS / "history.json", current=evaluate_all())
    for e in h:
        s = e["summary"]
        print(f"{e['short']:9} rules={s['rules']:3d} techniques={s['techniques']:3d} P={s['mean_precision']:.3f} R={s['mean_recall']:.3f}  {e['subject'][:60]}")
    return 0


def cmd_report(a) -> int:
    return _build_all(report_only=True, commits=a.commits)


def _build_all(report_only: bool = False, commits: int = 15) -> int:
    rules = load_rules()
    metrics = evaluate_all()
    _dump(REPORTS / "metrics.json", metrics)
    source = CONTRACT if CONTRACT.exists() else ROOT / "fixtures"
    drift = driftmod.check_all(rules, driftmod.load_observed(source))
    _dump(REPORTS / "drift.json", {**drift, "source": str(source)})
    layer = build_layer(metrics, drift)
    _dump(REPORTS / "navigator_layer.json", layer)
    history = build_history(commits=commits, cache=REPORTS / "history.json", current=metrics)
    data = build_data(metrics, drift, history, rules, str(source.relative_to(ROOT)))
    out = render_html(data, REPORTS / "dashboard.html")
    print(f"report: {out}  ({out.stat().st_size // 1024} KiB), layer: reports/navigator_layer.json, {len(history)} commits in trend")
    return 0


def cmd_all(a) -> int:
    rc = cmd_lint(a)
    a.out = str(ROOT / "build" / "converted")
    rc |= cmd_convert(a)
    a.out, a.gate = str(REPORTS / "metrics.json"), True
    rc |= cmd_evaluate(a)
    rc |= cmd_drift(argparse.Namespace(logs=None, schema=None, simulate=None, out=str(REPORTS / "drift.json"), fail_on_blind=True))
    rc |= _build_all(commits=a.commits)
    print("ALL CHECKS PASSED" if rc == 0 else "SOME CHECKS FAILED")
    return rc


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="detectforge", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("lint").set_defaults(fn=cmd_lint)
    c = sub.add_parser("convert"); c.add_argument("--out", default=str(ROOT / "build" / "converted")); c.set_defaults(fn=cmd_convert)
    sub.add_parser("synth").set_defaults(fn=cmd_synth)
    e = sub.add_parser("evaluate"); e.add_argument("--out", default=str(REPORTS / "metrics.json")); e.add_argument("--gate", action="store_true"); e.set_defaults(fn=cmd_evaluate)
    r = sub.add_parser("regress"); r.add_argument("--base-ref"); r.add_argument("--baseline"); r.set_defaults(fn=cmd_regress)
    s = sub.add_parser("schema"); s.add_argument("--logs", default=str(ROOT / "fixtures")); s.add_argument("--out", default=str(CONTRACT)); s.set_defaults(fn=cmd_schema)
    d = sub.add_parser("drift"); d.add_argument("--logs"); d.add_argument("--schema"); d.add_argument("--simulate", help="CommandLine=process.command_line,Image=")
    d.add_argument("--out", default=str(REPORTS / "drift.json")); d.add_argument("--fail-on-blind", action="store_true"); d.set_defaults(fn=cmd_drift)
    n = sub.add_parser("navigator"); n.add_argument("--out", default=str(REPORTS / "navigator_layer.json")); n.set_defaults(fn=cmd_navigator)
    h = sub.add_parser("history"); h.add_argument("--commits", type=int, default=15); h.set_defaults(fn=cmd_history)
    rp = sub.add_parser("report"); rp.add_argument("--commits", type=int, default=15); rp.set_defaults(fn=cmd_report)
    al = sub.add_parser("all"); al.add_argument("--commits", type=int, default=15); al.set_defaults(fn=cmd_all)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
