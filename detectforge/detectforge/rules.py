"""Rule loading, metadata access and static dependency analysis for Sigma rules."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any, Iterator

import yaml
import yaml as _yaml
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaExists, SigmaFieldReference, SigmaNull

from . import attack

ROOT = Path(__file__).resolve().parent.parent
TAG_RE = re.compile(r"^attack\.t(\d{4})(?:\.(\d{3}))?$", re.I)
Node = Any


def load_config(root: Path | None = None) -> dict:
    cfg = (root or ROOT) / "detectforge.yml"
    if not cfg.exists():
        cfg = ROOT / "detectforge.yml"
    return _yaml.safe_load(cfg.read_text())


# --------------------------------------------------------------------------------------
# Condition-tree helpers (pySigma expands selections into a tree of AND/OR/NOT + leaves)
# --------------------------------------------------------------------------------------
_BRANCH = (ConditionAND, ConditionOR, ConditionNOT)
_LEAF = (ConditionFieldEqualsValueExpression, ConditionValueExpression)


def walk(node: Node, negated: bool = False) -> Iterator[tuple[Node, bool]]:
    """Yield (leaf, is_under_NOT) for every leaf in the tree."""
    if isinstance(node, _LEAF):
        yield node, negated
    elif isinstance(node, _BRANCH):
        neg = negated ^ isinstance(node, ConditionNOT)
        for a in node.args:
            yield from walk(a, neg)


def leaf_fields(leaf: Node) -> set[str]:
    out: set[str] = set()
    if isinstance(leaf, ConditionFieldEqualsValueExpression):
        out.add(leaf.field)
        if isinstance(leaf.value, SigmaFieldReference):
            out.add(leaf.value.field)
    return out


def satisfiable(node: Node, missing: set[str]) -> bool:
    """Can the (sub)condition still evaluate to True if every field in *missing* is absent?

    Absent fields behave as NULL: they only satisfy `field: null` and `field|exists: false`.
    A NOT branch is conservatively assumed satisfiable (the rule degrades but is not blind).
    """
    if isinstance(node, ConditionAND):
        return all(satisfiable(a, missing) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(satisfiable(a, missing) for a in node.args)
    if isinstance(node, ConditionNOT):
        return True
    if isinstance(node, ConditionFieldEqualsValueExpression):
        if leaf_fields(node) & missing:
            v = node.value
            if isinstance(v, SigmaNull):
                return True
            if isinstance(v, SigmaExists) and not v.exists:
                return True
            return False
    return True


# --------------------------------------------------------------------------------------
@dataclass
class Rule:
    path: Path
    root: Path
    raw: dict
    sigma: SigmaRule
    text: str = field(repr=False, default="")

    # ---- identity / metadata
    @property
    def stem(self) -> str:
        return self.path.stem

    @property
    def id(self) -> str:
        return str(self.sigma.id)

    @property
    def title(self) -> str:
        return self.sigma.title

    @property
    def level(self) -> str:
        return self.sigma.level.name.lower() if self.sigma.level else "unknown"

    @property
    def status(self) -> str:
        return self.sigma.status.name.lower() if self.sigma.status else "unknown"

    @property
    def product(self) -> str | None:
        return self.sigma.logsource.product

    @property
    def category(self) -> str | None:
        return self.sigma.logsource.category

    @property
    def service(self) -> str | None:
        return self.sigma.logsource.service

    @property
    def platform(self) -> str:
        return self.product or "unknown"

    @property
    def falsepositives(self) -> list[str]:
        return list(self.sigma.falsepositives or [])

    @property
    def data_source(self) -> str | None:
        return self.raw.get("data_source")

    @property
    def description(self) -> str:
        return self.sigma.description or ""

    @property
    def techniques(self) -> list[str]:
        out = []
        for tag in self.raw.get("tags", []) or []:
            m = TAG_RE.match(str(tag))
            if m:
                out.append(f"T{m.group(1)}" + (f".{m.group(2)}" if m.group(2) else ""))
        return out

    @property
    def tactics(self) -> list[str]:
        out = []
        for tag in self.raw.get("tags", []) or []:
            t = str(tag).lower()
            if t.startswith("attack.") and not TAG_RE.match(t):
                name = t[len("attack."):].replace("_", "-")
                if name in attack.TACTIC_IDS:
                    out.append(name)
        return out

    @property
    def logsource_key(self) -> str:
        return "/".join([self.product or "-", self.category or "-", self.service or "-"])

    @property
    def rule_hash(self) -> str:
        return hashlib.sha1(self.text.encode()).hexdigest()[:12]

    # ---- fixtures
    @property
    def fixture_dir(self) -> Path | None:
        f = self.raw.get("fixtures")
        return (self.root / f) if f else None

    def fixture_files(self, kind: str) -> list[Path]:
        d = self.fixture_dir
        if not d or not d.is_dir():
            return []
        return sorted(d.glob(f"{kind}*.jsonl"))

    # ---- static analysis
    @cached_property
    def tree(self) -> Node:
        return self.sigma.detection.parsed_condition[0].parse()

    @cached_property
    def fields(self) -> set[str]:
        out: set[str] = set()
        for leaf, _ in walk(self.tree):
            out |= leaf_fields(leaf)
        return out

    @cached_property
    def filter_only_fields(self) -> set[str]:
        """Fields that appear only under NOT (exclusions / allow-lists)."""
        pos: set[str] = set()
        neg: set[str] = set()
        for leaf, negated in walk(self.tree):
            (neg if negated else pos).update(leaf_fields(leaf))
        return neg - pos

    def summary(self) -> dict:
        return {
            "id": self.id,
            "stem": self.stem,
            "title": self.title,
            "level": self.level,
            "status": self.status,
            "platform": self.platform,
            "logsource": self.logsource_key,
            "data_source": self.data_source,
            "techniques": self.techniques,
            "tactics": self.tactics,
            "falsepositives": self.falsepositives,
            "fields": sorted(self.fields),
            "rule_hash": self.rule_hash,
        }


def load_rule(path: Path, root: Path) -> Rule:
    text = path.read_text(encoding="utf-8")
    raw = yaml.safe_load(text)
    return Rule(path=path, root=root, raw=raw, sigma=SigmaRule.from_yaml(text), text=text)


def load_rules(root: Path | None = None) -> list[Rule]:
    """Load every rules/**/*.yml below *root* (defaults to the repository root)."""
    root = Path(root) if root else ROOT
    rules_dir = root / "rules"
    return [load_rule(p, root) for p in sorted(rules_dir.rglob("*.yml"))]
