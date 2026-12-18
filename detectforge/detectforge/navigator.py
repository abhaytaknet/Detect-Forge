"""ATT&CK Navigator layer (v4.5) generated from measured rule quality + drift status."""
from __future__ import annotations

from . import attack

STATUS_WEIGHT = {"ok": 1.0, "degraded": 0.5, "blind": 0.0}
LAYER_ATTACK_VERSION = "15"


def technique_scores(metrics: dict, drift: dict | None = None) -> dict[str, dict]:
    """technique id -> {score 0-100, rules, blind, degraded}. Score = mean(F1 x drift weight) x 100."""
    drift_rules = (drift or {}).get("rules", {})
    acc: dict[str, list[dict]] = {}
    for m in metrics["rules"].values():
        status = drift_rules.get(m["stem"], {}).get("status", "ok")
        for t in m["techniques"]:
            acc.setdefault(t, []).append({"stem": m["stem"], "f1": m["f1"], "status": status,
                                          "weighted": m["f1"] * STATUS_WEIGHT[status]})
    out = {}
    for t, rs in acc.items():
        out[t] = {
            "score": round(100 * sum(r["weighted"] for r in rs) / len(rs)),
            "rules": [r["stem"] for r in rs],
            "blind": [r["stem"] for r in rs if r["status"] == "blind"],
            "degraded": [r["stem"] for r in rs if r["status"] == "degraded"],
        }
    return out


def build_layer(metrics: dict, drift: dict | None = None) -> dict:
    scores = technique_scores(metrics, drift)
    techniques = []
    for tid in sorted(scores):
        s = scores[tid]
        comment = f"{len(s['rules'])} rule(s): " + ", ".join(s["rules"])
        if s["blind"]:
            comment += " | BLIND (schema drift): " + ", ".join(s["blind"])
        if s["degraded"]:
            comment += " | DEGRADED: " + ", ".join(s["degraded"])
        techniques.append({
            "techniqueID": tid,
            "score": s["score"],
            "comment": comment,
            "enabled": True,
            "showSubtechniques": "." in tid,
            "metadata": [
                {"name": "rules", "value": str(len(s["rules"]))},
                {"name": "blind", "value": str(len(s["blind"]))},
            ],
            "links": [],
        })
    g = metrics.get("git", {}).get("short", "")
    return {
        "name": "DetectForge coverage",
        "versions": {"attack": LAYER_ATTACK_VERSION, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": (f"Detection coverage measured by DetectForge ({metrics['summary']['rules']} rules, "
                        f"mean F1 {metrics['summary']['mean_f1']:.2f}) at commit {g}. "
                        "Score = mean(rule F1 x drift weight) x 100; blind rules count as 0."),
        "filters": {"platforms": ["Windows", "Linux"]},
        "sorting": 0,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True,
                   "showAggregateScores": False, "countUnscored": False, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#e5484d", "#f5d90a", "#30a46c"], "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "Blind / unreliable (0-33)", "color": "#e5484d"},
            {"label": "Partial (34-66)", "color": "#f5d90a"},
            {"label": "Validated coverage (67-100)", "color": "#30a46c"},
        ],
        "metadata": [{"name": "generator", "value": "DetectForge"}],
        "links": [],
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "selectVisibleTechniques": False,
    }


def coverage_matrix(metrics: dict, drift: dict | None = None) -> list[dict]:
    """Per-tactic technique cells (parent level, sub-techniques rolled up) for the HTML heatmap."""
    scores = technique_scores(metrics, drift)
    columns = []
    for tac_id, tac_name in attack.TACTICS:
        cells = []
        for tid, t in attack.TECHNIQUES.items():
            if tac_id not in t["tactics"]:
                continue
            covered = {k: v for k, v in scores.items() if attack.parent_of(k) == tid}
            rules = sorted({r for v in covered.values() for r in v["rules"]})
            if covered:
                score = round(sum(v["score"] * len(v["rules"]) for v in covered.values()) /
                              sum(len(v["rules"]) for v in covered.values()))
            else:
                score = None
            cells.append({
                "id": tid, "name": t["name"], "score": score, "rules": rules,
                "subs": [{"id": k, "name": attack.technique_name(k), "score": v["score"]} for k, v in sorted(covered.items()) if "." in k],
                "blind": sorted({r for v in covered.values() for r in v["blind"]}),
                "degraded": sorted({r for v in covered.values() for r in v["degraded"]}),
            })
        cells.sort(key=lambda c: (c["score"] is None, c["id"]))
        columns.append({"tactic": tac_id, "name": tac_name, "techniques": cells})
    return columns
