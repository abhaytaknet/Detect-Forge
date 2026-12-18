from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml
from sigma.rule import SigmaRule

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detectforge.evaluate import evaluate_all  # noqa: E402
from detectforge.rules import Rule, load_config, load_rules  # noqa: E402


@pytest.fixture(scope="session")
def cfg() -> dict:
    return load_config()


@pytest.fixture(scope="session")
def rules() -> list[Rule]:
    return load_rules()


@pytest.fixture(scope="session")
def metrics() -> dict:
    return evaluate_all()


def make_rule(detection: dict, condition: str = "sel", product: str = "linux",
              category: str | None = "process_creation", service: str | None = None) -> Rule:
    """Build an in-memory Rule from a detection dict (used by unit tests)."""
    ls = {"product": product}
    if category:
        ls["category"] = category
    if service:
        ls["service"] = service
    doc = {
        "title": "unit test rule", "id": "00000000-0000-4000-8000-000000000001", "status": "test",
        "description": "unit test rule used by pytest", "logsource": ls,
        "detection": {**detection, "condition": condition}, "level": "low",
    }
    text = yaml.safe_dump(doc)
    return Rule(path=Path("unit.yml"), root=ROOT, raw=doc, sigma=SigmaRule.from_yaml(text), text=text)


def ev(**kw) -> dict:
    return {"_product": "linux", "_category": "process_creation", **kw}
