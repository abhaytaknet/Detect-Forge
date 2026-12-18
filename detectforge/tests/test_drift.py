"""Schema-drift detection: static 'blind' analysis cross-checked against dynamic replay."""
from __future__ import annotations

import pytest

from detectforge import drift
from detectforge.evaluate import load_jsonl
from detectforge.localbackend import LocalEngine
from detectforge.rules import ROOT, load_rules

RULES = load_rules()
BY = {r.stem: r for r in RULES}
CONTRACT = ROOT / "schemas" / "contract.json"


def all_events():
    return [e for r in RULES for k in ("positive", "negative") for e in load_jsonl(r.fixture_files(k))]


def simulate(renames):
    obs = drift.observe(drift.apply_renames(all_events(), renames))
    return drift.check_all(RULES, obs, renames)


def test_healthy_schema_has_no_blind_rules():
    res = drift.check_all(RULES, drift.load_observed(CONTRACT))
    assert res["summary"]["blind"] == 0 and res["summary"]["degraded"] == 0


def test_contract_matches_fixture_corpus():
    obs = drift.observe(all_events())
    assert drift.diff_schema(obs, drift.load_observed(CONTRACT)) == {}


@pytest.mark.parametrize("renames", [
    {"CommandLine": "process.command_line"},
    {"Image": "process.executable"},
    {"ParentImage": None},
    {"CommandLine": None, "OriginalFileName": None},
    {"TargetFilename": "file.path", "EventID": "event.code"},
])
def test_static_verdict_agrees_with_replay(renames):
    """blind => replayed recall is 0; ok => replayed recall unchanged (1.0); degraded => something in between."""
    res = simulate(renames)
    for r in res["rules"].values():
        rr = r["replay_recall"]
        if r["status"] == "blind":
            assert rr == 0.0, (r["rule"], r)
        elif r["status"] == "ok":
            assert rr == 1.0, (r["rule"], r)
        else:
            assert r["missing"]


def test_command_line_rename_blinds_expected_rules_and_suggests_fix():
    res = simulate({"CommandLine": "process.command_line"})
    r = res["rules"]["win_proc_net_user_add"]
    assert r["status"] == "blind" and r["missing"] == ["CommandLine"]
    assert r["suggestions"]["CommandLine"][0]["field"] == "process.command_line"
    assert res["rules"]["win_sec_audit_log_cleared"]["status"] == "ok"  # does not use CommandLine
    assert res["rules"]["win_net_lolbin_outbound_suspicious_port"]["status"] == "ok"


def test_missing_exclusion_field_is_degraded_and_causes_false_positives():
    renames = {"ParentImage": None}
    res = simulate(renames)
    r = res["rules"]["win_proc_powershell_encoded_command"]
    assert r["status"] == "degraded" and "false-positive" in r["reason"]
    assert r["replay_recall"] == 1.0
    # dynamic proof: the SCCM allow-listed benign event now alerts
    neg = drift.apply_renames(load_jsonl(BY["win_proc_powershell_encoded_command"].fixture_files("negative")), renames)
    assert len(LocalEngine(neg).match(BY["win_proc_powershell_encoded_command"])) >= 1


def test_missing_alternative_branch_is_degraded_not_blind():
    res = simulate({"OriginalFileName": None})
    r = res["rules"]["win_proc_wmic_process_call_create"]
    assert r["status"] == "degraded" and "recall" in r["reason"]
    assert r["replay_recall"] < 1.0


def test_logsource_disappearing_is_blind():
    events = [e for e in all_events() if e["_product"] == "windows"]
    res = drift.check_all(RULES, drift.observe(events))
    lin = [r for r in res["rules"].values() if r["logsource"].startswith("linux")]
    assert lin and all(r["status"] == "blind" and "no events observed" in r["reason"] for r in lin)


def test_diff_schema_and_suggestions():
    old = drift.observe([{"_product": "linux", "_category": "process_creation", "CommandLine": "x", "Image": "y"}])
    new = drift.observe([{"_product": "linux", "_category": "process_creation", "process.command_line": "x", "Image": "y"}])
    d = drift.diff_schema(old, new)["linux/process_creation/-"]
    assert d["removed"] == ["CommandLine"] and d["added"] == ["process.command_line"]
    assert drift.suggest_renames("TargetFilename", ["file.path", "Image"])[0]["field"] == "file.path"
    assert drift.suggest_renames("CommandLine", ["process_commandline"])[0]["score"] >= 0.85


def test_nested_events_flatten_to_dotted_fields():
    assert drift.flatten({"process": {"command_line": "x", "parent": {"name": "y"}}, "a": 1}) == {
        "process.command_line": "x", "process.parent.name": "y", "a": 1}
