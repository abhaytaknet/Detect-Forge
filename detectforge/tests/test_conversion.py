"""pySigma conversion to Splunk SPL / Elastic EQL and to the local DuckDB backend."""
from __future__ import annotations

import pytest

from detectforge.convert import convert_all, to_eql, to_spl, to_sql
from detectforge.localbackend import LocalEngine
from detectforge.rules import load_rules

RULES = load_rules()
IDS = [r.stem for r in RULES]
BY_STEM = {r.stem: r for r in RULES}


@pytest.mark.parametrize("rule", RULES, ids=IDS)
def test_converts_to_all_targets(rule):
    spl, eql = to_spl(rule), to_eql(rule)
    assert spl and all(q.strip() for q in spl)
    assert eql and all("where" in q for q in eql)
    sql = to_sql(rule)
    assert sql.startswith("SELECT id FROM events")
    LocalEngine([]).query(sql)  # SQL must at least parse and execute


def test_spl_content_spotcheck():
    spl = to_spl(BY_STEM["win_proc_net_user_add"])[0]
    assert "Image" in spl and "net.exe" in spl and "/add" in spl


def test_eql_ecs_field_mapping_windows_and_linux():
    assert "process.command_line" in to_eql(BY_STEM["win_proc_net_user_add"])[0]
    assert "process.command_line" in to_eql(BY_STEM["lnx_proc_shadow_file_read"])[0]


def test_convert_all_writes_files(tmp_path):
    summary = convert_all(RULES, tmp_path)
    assert summary["rules"] == len(RULES)
    assert not any(summary["failed"].values())
    for t in ("spl", "eql", "sql"):
        assert len(list((tmp_path / t).glob(f"*.{t}"))) == len(RULES)


def test_conversion_does_not_mutate_the_rule():
    """Regression: pySigma pipelines mutate rules in place; converting must not corrupt later targets."""
    r = BY_STEM["win_proc_net_user_add"]
    first = to_spl(r)
    to_eql(r)
    assert to_spl(r) == first
    assert "process.command_line" not in to_sql(r)
