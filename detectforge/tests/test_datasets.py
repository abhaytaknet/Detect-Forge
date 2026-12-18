"""Dataset normalisation (offline) and an opt-in network test for the public sample sources."""
from __future__ import annotations

import pytest

from detectforge import datasets
from detectforge.localbackend import LocalEngine
from detectforge.rules import ROOT, load_rules


def test_normalize_sysmon_evtx_style_event():
    ev = datasets.normalize({"EventID": "10", "Channel": "Microsoft-Windows-Sysmon/Operational",
                             "SourceImage": "C:\\x.exe", "TargetImage": "C:\\Windows\\system32\\lsass.exe",
                             "GrantedAccess": "0x00001010"})
    assert ev["EventID"] == 10 and ev["_category"] == "process_access" and ev["_service"] == "sysmon"
    rule = next(r for r in load_rules() if r.stem == "win_acc_lsass_suspicious_access")
    assert LocalEngine([ev]).match(rule) == [0]  # zero-padded real-world access mask must match


def test_normalize_mordor_nested_winlog_event_and_security_4688():
    ev = datasets.normalize({"winlog": {"channel": "security", "event_id": 4688,
                                        "event_data": {"NewProcessName": "C:\\Windows\\System32\\net.exe",
                                                       "ParentProcessName": "C:\\Windows\\System32\\cmd.exe",
                                                       "CommandLine": "net user x y /add"}}})
    assert ev["_service"] == "security" and ev["_category"] == "process_creation"
    assert ev["Image"].endswith("net.exe") and ev["CommandLine"].startswith("net user")
    rule = next(r for r in load_rules() if r.stem == "win_proc_net_user_add")
    assert LocalEngine([ev]).match(rule) == [0]


def test_normalize_system_7045_uses_imagepath():
    ev = datasets.normalize({"EventID": "7045", "Channel": "System", "ServiceName": "x", "ImagePath": "%COMSPEC% /c calc"})
    rule = next(r for r in load_rules() if r.stem == "win_sys_service_install_suspicious_binary")
    assert LocalEngine([ev]).match(rule) == [0]


def test_normalize_rejects_events_without_id():
    assert datasets.normalize({"Channel": "Security"}) is None


def test_manifest_is_wellformed():
    stems = {r.stem for r in load_rules()}
    for m in datasets.MANIFEST:
        assert m["src"] in ("evtx", "mordor") and m["path"]
        assert set(m["expect"]) <= stems


@pytest.mark.skipif(not (ROOT / "datasets" / "raw").exists(), reason="datasets not downloaded (scripts/fetch_datasets.py --download)")
def test_cached_public_samples_hit_expected_rules():
    rules = load_rules()
    checked = 0
    for m in datasets.MANIFEST:
        p = ROOT / "datasets" / "raw" / datasets.local_name(m)
        if not p.exists() or not m["expect"]:
            continue
        fired = datasets.evaluate_dataset(datasets.load_events(p, m), rules)
        assert set(m["expect"]) <= set(fired), (m["path"], sorted(fired))
        checked += 1
    assert checked


@pytest.mark.network
def test_download_one_public_sample(tmp_path):
    entry = datasets.MANIFEST[0]
    p = datasets.download(entry, tmp_path)
    assert p.stat().st_size > 1000
    assert any(datasets.load_events(p, entry))
