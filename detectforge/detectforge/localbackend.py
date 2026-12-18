"""Zero-cost local detection backend: Sigma -> DuckDB SQL, executed on JSON events.

Events are stored as one JSON document per row (`events(id, raw)`), so missing / renamed
fields simply evaluate to NULL - exactly what is needed to model schema drift. Every atomic
predicate is wrapped in COALESCE(..., FALSE) so that `NOT` over an absent field behaves like
a real SIEM (the exclusion silently stops working instead of dropping the event).
"""
from __future__ import annotations

import copy
import ipaddress
import json
from typing import Any, ClassVar, Iterable

import duckdb
from sigma.conditions import ConditionFieldEqualsValueExpression, ConditionNOT, ConditionAND, ConditionOR, ConditionValueExpression
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.types import SigmaString, SpecialChars

RAW = "raw"


def _like(s: SigmaString) -> str:
    out = []
    for part in s.s:
        if isinstance(part, str):
            out.append(part.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))
        elif part == SpecialChars.WILDCARD_MULTI:
            out.append("%")
        else:
            out.append("_")
    return "".join(out).replace("'", "''")


def _lit(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def col(field: str) -> str:
    safe = field.replace("'", "").replace('"', "")
    return f"json_extract_string({RAW}, '$.\"{safe}\"')"


def _p(expr: str) -> str:
    return f"COALESCE({expr}, FALSE)"


class DuckDBBackend(TextQueryBackend):
    """pySigma backend producing a DuckDB boolean expression for one rule."""

    name: ClassVar[str] = "DetectForge local DuckDB backend"
    identifier: ClassVar[str] = "duckdb-local"
    formats: ClassVar[dict[str, str]] = {"default": "DuckDB SQL boolean expression"}
    requires_pipeline: ClassVar[bool] = False

    precedence: ClassVar[tuple] = (ConditionNOT, ConditionAND, ConditionOR)
    group_expression: ClassVar[str] = "({expr})"
    token_separator: ClassVar[str] = " "
    or_token: ClassVar[str] = "OR"
    and_token: ClassVar[str] = "AND"
    not_token: ClassVar[str] = "NOT"
    eq_token: ClassVar[str] = " = "
    str_quote: ClassVar[str] = "'"
    wildcard_multi: ClassVar[str] = "%"
    wildcard_single: ClassVar[str] = "_"
    escape_char: ClassVar[str] = "\\"
    add_escaped: ClassVar[str] = "\\"

    # ---- fields -------------------------------------------------------------------
    def escape_and_quote_field(self, field_name: str) -> str:
        return col(field_name)

    # ---- string / number / bool / null ----------------------------------------------
    def convert_condition_field_eq_val_str(self, cond: ConditionFieldEqualsValueExpression, state: ConversionState) -> str:
        return _p(f"{col(cond.field)} ILIKE '{_like(cond.value)}' ESCAPE '\\'")

    def convert_condition_field_eq_val_str_case_sensitive(self, cond, state) -> str:
        return _p(f"{col(cond.field)} LIKE '{_like(cond.value)}' ESCAPE '\\'")

    def convert_condition_field_eq_val_num(self, cond, state) -> str:
        return _p(f"TRY_CAST({col(cond.field)} AS DOUBLE) = {cond.value.number}")

    def convert_condition_field_eq_val_bool(self, cond, state) -> str:
        return _p(f"lower({col(cond.field)}) = '{'true' if cond.value.boolean else 'false'}'")

    def convert_condition_field_eq_val_null(self, cond, state) -> str:
        return f"{col(cond.field)} IS NULL"

    def convert_condition_field_eq_val_exists(self, cond, state) -> str:
        return f"{col(cond.field)} IS {'NOT ' if cond.value.exists else ''}NULL"

    def convert_condition_field_eq_val_re(self, cond, state) -> str:
        rx = cond.value
        flags = "".join(
            {"IGNORECASE": "i", "MULTILINE": "m", "DOTALL": "s"}.get(getattr(f, "name", str(f)), "")
            for f in (rx.flags or ())
        )
        pat = (f"(?{flags})" if flags else "") + str(rx.regexp)
        return _p(f"regexp_matches({col(cond.field)}, {_lit(pat)})")

    def convert_condition_field_eq_val_cidr(self, cond, state) -> str:
        net = ipaddress.ip_network(str(cond.value.cidr), strict=False)
        if net.version != 4:
            raise NotImplementedError("local backend supports IPv4 CIDR only")
        f = col(cond.field)
        ip_int = " + ".join(
            f"TRY_CAST(split_part({f}, '.', {i + 1}) AS BIGINT) * {256 ** (3 - i)}" for i in range(4)
        )
        shift = 2 ** (32 - net.prefixlen)
        return _p(
            f"regexp_matches({f}, '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$') "
            f"AND ({ip_int}) // {shift} = {int(net.network_address) // shift}"
        )

    def convert_condition_field_compare_op_val(self, cond, state) -> str:
        op = {"LT": "<", "LTE": "<=", "GT": ">", "GTE": ">="}[cond.value.op.name]
        return _p(f"TRY_CAST({col(cond.field)} AS DOUBLE) {op} {cond.value.number.number}")

    def convert_condition_field_eq_field(self, cond, state) -> str:
        return _p(f"lower({col(cond.field)}) = lower({col(cond.value.field)})")

    # ---- keyword searches (value without a field) ----------------------------------
    def convert_condition_val_str(self, cond: ConditionValueExpression, state: ConversionState) -> str:
        return _p(f"{RAW} ILIKE '%{_like(cond.value)}%' ESCAPE '\\'")

    def convert_condition_val_num(self, cond, state) -> str:
        return _p(f"{RAW} LIKE '%{cond.value.number}%'")

    def convert_condition_val_re(self, cond, state) -> str:
        return _p(f"regexp_matches({RAW}, {_lit(str(cond.value.regexp))})")


# --------------------------------------------------------------------------------------
def logsource_predicate(rule) -> str:
    parts = []
    for key, val in (("_product", rule.product), ("_category", rule.category), ("_service", rule.service)):
        if val:
            parts.append(f"lower({col(key)}) = {_lit(str(val).lower())}")
    return " AND ".join(parts) or "TRUE"


_BACKEND = DuckDBBackend()


def rule_expression(rule) -> str:
    """Boolean SQL expression for the rule's detection logic only."""
    queries = _BACKEND.convert_rule(copy.deepcopy(rule.sigma))
    if len(queries) != 1:
        raise ValueError(f"{rule.stem}: expected 1 query, got {len(queries)}")
    return queries[0]


def rule_sql(rule) -> str:
    return f"SELECT id FROM events WHERE ({logsource_predicate(rule)}) AND ({rule_expression(rule)}) ORDER BY id"


class LocalEngine:
    """In-memory DuckDB table of JSON events + helpers to run Sigma rules on it."""

    def __init__(self, events: Iterable[dict[str, Any]]):
        self.con = duckdb.connect(":memory:")
        self.con.execute(f"CREATE TABLE events(id INTEGER, {RAW} VARCHAR)")
        rows = [(i, json.dumps(e, separators=(",", ":"))) for i, e in enumerate(events)]
        self.count = len(rows)
        if rows:
            self.con.executemany("INSERT INTO events VALUES (?, ?)", rows)

    def match(self, rule) -> list[int]:
        return [r[0] for r in self.con.execute(rule_sql(rule)).fetchall()]

    def query(self, sql: str) -> list[tuple]:
        return self.con.execute(sql).fetchall()

    def close(self) -> None:
        self.con.close()
