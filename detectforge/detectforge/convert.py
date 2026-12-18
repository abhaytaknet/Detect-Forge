"""Sigma -> Splunk SPL / Elastic EQL (pySigma) and -> local DuckDB SQL."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from sigma.backends.elasticsearch import EqlBackend
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation

from .localbackend import rule_sql
from .rules import Rule

# Linux telemetry in this project is normalised to Sysmon-for-Linux style field names;
# map them to ECS for the Elastic target. Splunk keeps the normalised names (CIM-style
# TA mappings differ per deployment - see README limitations).
LINUX_ECS_MAP = {
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "User": "user.name",
    "TargetFilename": "file.path",
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
}


def _linux_ecs() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="detectforge linux ecs",
        priority=20,
        items=[ProcessingItem(identifier="linux_ecs_fields", transformation=FieldMappingTransformation(LINUX_ECS_MAP))],
    )


def to_spl(rule: Rule) -> list[str]:
    pipe = splunk_windows_pipeline() if rule.product == "windows" else ProcessingPipeline()
    # pySigma pipelines mutate the rule in place -> always convert a private copy
    return SplunkBackend(pipe).convert_rule(copy.deepcopy(rule.sigma))


def to_eql(rule: Rule) -> list[str]:
    pipe = ecs_windows() if rule.product == "windows" else _linux_ecs()
    return EqlBackend(pipe).convert_rule(copy.deepcopy(rule.sigma))


def to_sql(rule: Rule) -> str:
    return rule_sql(rule)


TARGETS = {"spl": to_spl, "eql": to_eql, "sql": lambda r: [to_sql(r)]}


def convert_all(rules: list[Rule], outdir: Path) -> dict:
    """Convert every rule to every target; returns a summary and writes one file per rule/target."""
    outdir = Path(outdir)
    results: dict[str, dict] = {}
    for target in TARGETS:
        (outdir / target).mkdir(parents=True, exist_ok=True)
    for r in rules:
        entry: dict = {}
        for target, fn in TARGETS.items():
            try:
                queries = fn(r)
                if not queries or not all(q.strip() for q in queries):
                    raise ValueError("empty query")
                (outdir / target / f"{r.stem}.{target}").write_text("\n".join(queries) + "\n")
                entry[target] = {"ok": True, "chars": sum(len(q) for q in queries)}
            except Exception as exc:  # noqa: BLE001 - report every failure, do not stop at the first
                entry[target] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        results[r.stem] = entry
    summary = {
        "rules": len(rules),
        "failed": {k: [s for s, e in results.items() if not e[k]["ok"]] for k in TARGETS},
        "results": results,
    }
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2))
    return summary
