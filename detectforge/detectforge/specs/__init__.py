"""Per-rule fixture specifications. Each module exposes SPECS = {rule_stem: {"pos": [...], "neg": [...]}}."""
from __future__ import annotations

import importlib

_MODULES = ["win_proc", "win_proc_b", "win_misc", "lnx_a", "lnx_b"]

SPECS: dict[str, dict] = {}
for _m in _MODULES:
    try:
        SPECS.update(importlib.import_module(f"{__name__}.{_m}").SPECS)
    except ModuleNotFoundError as exc:  # spec module not written yet
        if exc.name != f"{__name__}.{_m}":
            raise
