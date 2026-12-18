"""Static HTML dashboard: coverage heatmap, per-rule scorecards, drift panel, trend over commits."""
from __future__ import annotations

import json
from pathlib import Path

from .convert import to_eql, to_spl, to_sql
from .navigator import coverage_matrix
from .rules import Rule

TEMPLATE = Path(__file__).parent / "templates" / "dashboard.html"


def build_data(metrics: dict, drift: dict, history: list[dict], rules: list[Rule], drift_source: str) -> dict:
    by_id = {r.id: r for r in rules}
    rows = []
    for rid, m in metrics["rules"].items():
        r = by_id[rid]
        rows.append({
            **m,
            "description": r.description,
            "fixtures": str(r.fixture_dir.relative_to(r.root)) if r.fixture_dir else "",
            "drift": drift["rules"].get(r.stem, {"status": "ok", "missing": [], "suggestions": {}, "reason": ""}),
            "queries": {"spl": "\n".join(to_spl(r)), "eql": "\n".join(to_eql(r)), "sql": to_sql(r)},
        })
    rows.sort(key=lambda x: x["stem"])
    summary = {**metrics["summary"]}
    return {
        "generated_at": metrics["generated_at"],
        "git": metrics["git"],
        "summary": summary,
        "rules": rows,
        "matrix": coverage_matrix(metrics, drift),
        "history": history,
        "drift": {"summary": drift["summary"], "source": drift_source},
    }


def render_html(data: dict, out: Path) -> Path:
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = TEMPLATE.read_text(encoding="utf-8").replace("/*__DATA__*/null", payload)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out
