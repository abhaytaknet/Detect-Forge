"""Schema-drift detection: which rules silently stopped working because log fields vanished or were renamed.

Input is either a log sample (JSONL file/dir) or a stored schema contract (`schemas/contract.json`).
For each rule the *static* analysis walks the expanded Sigma condition tree with the missing fields
treated as NULL:

* ``blind``     - the condition can no longer evaluate to True (a required field is gone, or no events
                  at all arrive for the rule's log source).
* ``degraded``  - the rule still fires, but an alternative branch (lower recall) or an exclusion /
                  allow-list field (higher false-positive rate) is gone.
* ``ok``        - every referenced field is present.

`replay_recall` is the dynamic cross-check: replay the rule's positive fixture through the same field
renames and measure the real recall.
"""
from __future__ import annotations

import difflib
import json
import re
from pathlib import Path
from typing import Any, Iterable

from .evaluate import load_jsonl
from .localbackend import LocalEngine
from .rules import Rule, satisfiable

ROUTING = {"_product", "_category", "_service"}

# Frequent renames between Sysmon/WEF-style names and ECS / vendor names.
ALIASES: dict[str, list[str]] = {
    "Image": ["process.executable", "process.name", "exe", "NewProcessName", "process_path"],
    "CommandLine": ["process.command_line", "command_line", "cmdline", "process_command_line", "proctitle"],
    "ParentImage": ["process.parent.executable", "parent_exe", "ParentProcessName", "parent_process_path"],
    "ParentCommandLine": ["process.parent.command_line", "parent_command_line"],
    "OriginalFileName": ["process.pe.original_file_name", "original_file_name"],
    "User": ["user.name", "UserName", "user"],
    "TargetFilename": ["file.path", "file_path", "target_path"],
    "DestinationIp": ["destination.ip", "dst_ip", "dest_ip"],
    "DestinationPort": ["destination.port", "dst_port", "dest_port"],
    "TargetObject": ["registry.path", "registry_key"],
    "Details": ["registry.data.strings", "registry_value"],
    "EventID": ["event.code", "event_id", "winlog.event_id"],
    "message": ["log.message", "msg", "event.original"],
    "program": ["process.name", "syslog.appname", "app"],
}


def ls_key(ev: dict) -> str:
    return "/".join([str(ev.get("_product", "-")), str(ev.get("_category", "-")), str(ev.get("_service", "-"))])


def observe(events: Iterable[dict[str, Any]]) -> dict:
    """Summarise which fields (with how many non-null occurrences) each log source delivers."""
    ls: dict[str, dict] = {}
    for ev in events:
        entry = ls.setdefault(ls_key(ev), {"events": 0, "fields": {}})
        entry["events"] += 1
        for k, v in ev.items():
            if k in ROUTING or v is None:
                continue
            entry["fields"][k] = entry["fields"].get(k, 0) + 1
    return {"logsources": {k: ls[k] for k in sorted(ls)}}


def load_observed(path: Path) -> dict:
    """Accept a contract JSON, a JSONL file or a directory tree of JSONL files."""
    path = Path(path)
    if path.is_file() and path.suffix == ".json":
        data = json.loads(path.read_text())
        if "logsources" in data:
            return data
        raise ValueError(f"{path} is not a DetectForge schema contract")
    files = sorted(path.rglob("*.jsonl")) if path.is_dir() else [path]
    return observe(load_jsonl(files))


def flatten(ev: dict, prefix: str = "") -> dict:
    out: dict = {}
    for k, v in ev.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def apply_renames(events: list[dict], renames: dict[str, str | None]) -> list[dict]:
    """Simulate drift: rename fields (new name) or drop them (new name None)."""
    out = []
    for ev in events:
        n: dict = {}
        for k, v in ev.items():
            if k in renames:
                if renames[k]:
                    n[renames[k]] = v
            else:
                n[k] = v
        out.append(n)
    return out


def _parts(key: str) -> tuple[str, str, str]:
    p = key.split("/")
    return p[0], p[1], p[2]


def matching_logsources(rule: Rule, observed: dict) -> list[str]:
    want = (rule.product, rule.category, rule.service)
    keys = []
    for key in observed["logsources"]:
        have = _parts(key)
        if all(w is None or w.lower() == h.lower() for w, h in zip(want, have)):
            keys.append(key)
    return keys


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def suggest_renames(missing: str, available: Iterable[str], taken: set[str] = frozenset()) -> list[dict]:
    """Rank candidate new names for a vanished field (alias table + fuzzy match)."""
    cands = []
    nm = _norm(missing)
    for a in available:
        if a in taken or (a in ALIASES and a != missing):  # never suggest another canonical field
            continue
        na = _norm(a)
        if a in ALIASES.get(missing, []):
            score = 1.0
        elif nm and na and (nm in na or na in nm):
            score = 0.85
        else:
            score = difflib.SequenceMatcher(None, nm, na).ratio()
        if score >= 0.6:
            cands.append({"field": a, "score": round(score, 2)})
    return sorted(cands, key=lambda c: -c["score"])[:3]


def check_rule(rule: Rule, observed: dict, min_presence: float = 0.0) -> dict:
    keys = matching_logsources(rule, observed)
    available: dict[str, float] = {}
    n_events = 0
    for k in keys:
        e = observed["logsources"][k]
        n_events += e["events"]
        for f, c in e["fields"].items():
            if c > 0 and c / max(e["events"], 1) >= min_presence:
                available[f] = max(available.get(f, 0.0), round(c / max(e["events"], 1), 3))
    base = {"rule": rule.stem, "id": rule.id, "logsource": rule.logsource_key, "events_seen": n_events,
            "required_fields": sorted(rule.fields)}
    if not keys:
        return {**base, "status": "blind", "missing": sorted(rule.fields), "suggestions": {},
                "reason": f"no events observed for log source {rule.logsource_key} (pipeline down or category renamed)"}
    missing = {f for f in rule.fields if f not in available}
    if not missing:
        return {**base, "status": "ok", "missing": [], "suggestions": {}, "reason": "all referenced fields present"}
    suggestions = {f: suggest_renames(f, available, taken=set(rule.fields)) for f in sorted(missing)}
    suggestions = {f: s for f, s in suggestions.items() if s}
    if not satisfiable(rule.tree, missing):
        return {**base, "status": "blind", "missing": sorted(missing), "suggestions": suggestions,
                "reason": "required field(s) missing: rule can no longer match any event: " + ", ".join(sorted(missing))}
    only_filter = missing & rule.filter_only_fields
    why = []
    if only_filter:
        why.append("exclusion field(s) missing (false-positive risk): " + ", ".join(sorted(only_filter)))
    rest = missing - only_filter
    if rest:
        why.append("alternative detection branch(es) lost (recall drops): " + ", ".join(sorted(rest)))
    return {**base, "status": "degraded", "missing": sorted(missing), "suggestions": suggestions, "reason": "; ".join(why)}


def replay_recall(rule: Rule, renames: dict[str, str | None]) -> float | None:
    """Dynamic confirmation: recall of the rule on its positive fixture after the renames."""
    pos = load_jsonl(rule.fixture_files("positive"))
    if not pos:
        return None
    engine = LocalEngine(apply_renames(pos, renames))
    try:
        return round(len(engine.match(rule)) / len(pos), 4)
    finally:
        engine.close()


def check_all(rules: list[Rule], observed: dict, renames: dict[str, str | None] | None = None,
              min_presence: float = 0.0) -> dict:
    results = [check_rule(r, observed, min_presence) for r in rules]
    if renames:
        by = {r.stem: r for r in rules}
        for res in results:
            res["replay_recall"] = replay_recall(by[res["rule"]], renames)
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("ok", "degraded", "blind")}
    return {"summary": {**counts, "rules": len(results), "simulated_renames": renames or {}},
            "rules": {r["rule"]: r for r in results}}


def diff_schema(old: dict, new: dict) -> dict:
    """Field-level diff of two schema contracts (what changed upstream)."""
    out: dict = {}
    for key in sorted(set(old["logsources"]) | set(new["logsources"])):
        o = set(old["logsources"].get(key, {}).get("fields", {}))
        n = set(new["logsources"].get(key, {}).get("fields", {}))
        if o != n or key not in old["logsources"] or key not in new["logsources"]:
            out[key] = {"removed": sorted(o - n), "added": sorted(n - o),
                        "logsource_missing": key not in new["logsources"]}
    return out
