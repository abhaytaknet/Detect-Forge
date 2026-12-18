"""Sigma lint + DetectForge policy checks (metadata, ATT&CK tags, fixtures)."""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, asdict
from pathlib import Path

import yaml
from sigma.exceptions import SigmaError
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

from . import attack
from .rules import Rule, load_config, load_rule, ROOT

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable"}
PLATFORM_PREFIX = {"windows": "win_", "linux": "lnx_"}
# validators that do not apply to this repo's style (own telemetry names, custom keys).
# "attacktag" is skipped because pySigma ships ATT&CK v20 (Defense Evasion split into new tactics)
# while DetectForge pins the classic v15 taxonomy; tags are validated against detectforge/attack.py.
SKIP_VALIDATORS = {"attacktag", "duplicate_filename", "fieldname_logsource", "custom_attributes", "tlptag", "tlpv1_tag", "tlpv2_tag"}


@dataclass
class Issue:
    rule: str
    severity: str  # error | warning
    code: str
    message: str

    def __str__(self) -> str:
        return f"[{self.severity.upper()}] {self.rule}: {self.code} - {self.message}"


def _validator() -> SigmaValidator:
    vals = InstalledSigmaPlugins.autodiscover().validators
    return SigmaValidator([v for k, v in vals.items() if k not in SKIP_VALIDATORS])


def count_events(path: Path) -> int:
    n = 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            json.loads(line)
            n += 1
    return n


def lint_rule(rule: Rule, cfg: dict, validator: SigmaValidator | None = None) -> list[Issue]:
    out: list[Issue] = []
    name = rule.stem

    def err(code: str, msg: str) -> None:
        out.append(Issue(name, "error", code, msg))

    def warn(code: str, msg: str) -> None:
        out.append(Issue(name, "warning", code, msg))

    # --- pySigma validators
    if validator is not None:
        for issue in validator.validate_rule(rule.sigma):
            out.append(Issue(name, "error" if issue.severity.name in ("HIGH", "MEDIUM") else "warning",
                             type(issue).__name__, str(issue)))

    # --- naming / placement
    plat = rule.product or ""
    prefix = PLATFORM_PREFIX.get(plat)
    if prefix is None:
        err("logsource-product", f"product must be one of {sorted(PLATFORM_PREFIX)}, got {plat!r}")
    else:
        if not rule.stem.startswith(prefix):
            err("filename", f"file name must start with {prefix!r}")
        if rule.path.parent.name != plat:
            err("directory", f"rule must live in rules/{plat}/")
    if not rule.category and not rule.service:
        err("logsource", "logsource needs a category or a service")

    # --- metadata
    raw = rule.raw
    try:
        uuid.UUID(str(raw.get("id")))
    except ValueError:
        err("id", "id must be a UUID")
    if len(rule.description) < 40:
        err("description", "description must be at least 40 characters")
    if not raw.get("author"):
        err("author", "author missing")
    if not raw.get("date"):
        err("date", "date missing")
    if rule.level not in LEVELS:
        err("level", f"level must be one of {sorted(LEVELS)}")
    if rule.status not in STATUSES:
        err("status", f"status must be one of {sorted(STATUSES)}")
    if not rule.data_source:
        err("data_source", "custom field 'data_source' missing (e.g. 'Sysmon EID 1')")

    fps = [str(f) for f in rule.falsepositives]
    if not fps or all(f.strip().lower() in ("unknown", "none", "") for f in fps):
        err("falsepositives", "document at least one concrete false-positive source")

    # --- ATT&CK
    techs = rule.techniques
    if not techs:
        err("attack-tag", "no attack.tXXXX technique tag")
    for t in techs:
        if not attack.is_known(t):
            err("attack-unknown", f"{t} is not in the bundled ATT&CK catalogue (detectforge/attack.py)")
    if not rule.tactics:
        err("attack-tactic", "no attack.<tactic> tag")
    known_tactics = {x for t in techs for x in attack.tactics_of(t)}
    for tac in rule.tactics:
        if known_tactics and tac not in known_tactics:
            err("attack-tactic-mismatch", f"tactic {tac!r} is not valid for {techs}")

    # --- fixtures
    gates = cfg["gates"]
    if not rule.fixture_dir:
        err("fixtures-link", "custom field 'fixtures' (directory) missing")
    else:
        for kind, floor in (("positive", gates["min_positive_events"]), ("negative", gates["min_negative_events"])):
            files = rule.fixture_files(kind)
            if not files:
                err(f"fixture-{kind}", f"missing {kind} fixture in {rule.fixture_dir.relative_to(rule.root)}/")
                continue
            try:
                n = sum(count_events(f) for f in files)
            except json.JSONDecodeError as exc:
                err(f"fixture-{kind}", f"invalid JSON in fixture: {exc}")
                continue
            if n < floor:
                err(f"fixture-{kind}", f"{n} {kind} events, need at least {floor}")
    return out


def lint_all(root: Path | None = None, strict_validators: bool = True) -> tuple[list[Issue], int]:
    root = Path(root) if root else ROOT
    cfg = load_config(root)
    validator = _validator() if strict_validators else None
    issues: list[Issue] = []
    rules: list[Rule] = []
    for p in sorted((root / "rules").rglob("*.yml")):
        try:
            rules.append(load_rule(p, root))
        except (SigmaError, yaml.YAMLError) as exc:
            issues.append(Issue(p.stem, "error", "parse", f"{type(exc).__name__}: {exc}"))
    seen: dict[str, str] = {}
    for r in rules:
        issues += lint_rule(r, cfg, validator)
        if r.id in seen:
            issues.append(Issue(r.stem, "error", "duplicate-id", f"id already used by {seen[r.id]}"))
        seen[r.id] = r.stem
    lib = cfg["library"]
    techs = {t for r in rules for t in r.techniques}
    if len(rules) < lib["min_rules"]:
        issues.append(Issue("<library>", "error", "min-rules", f"{len(rules)} rules, need {lib['min_rules']}"))
    if len({attack.parent_of(t) + ("." + t.split(".")[1] if "." in t else "") for t in techs}) < lib["min_techniques"]:
        issues.append(Issue("<library>", "error", "min-techniques", f"{len(techs)} techniques, need {lib['min_techniques']}"))
    # orphaned fixture directories (fixtures without a rule)
    stems = {r.stem for r in rules}
    fx = root / "fixtures"
    if fx.is_dir():
        for d in sorted(fx.iterdir()):
            if d.is_dir() and d.name not in stems:
                issues.append(Issue(d.name, "warning", "orphan-fixture", "fixture directory has no rule"))
    return issues, len(rules)


def as_json(issues: list[Issue]) -> str:
    return json.dumps([asdict(i) for i in issues], indent=2)
