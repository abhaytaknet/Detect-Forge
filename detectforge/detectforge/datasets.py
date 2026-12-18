"""Public dataset ingestion (EVTX-ATTACK-SAMPLES, Security-Datasets/Mordor) + real-data rule evaluation.

Nothing here is needed for the unit-test suite (which uses synthesized fixtures); it exists to
sanity-check the rules against logs that someone else generated.
"""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any, Iterator

from .drift import flatten
from .localbackend import LocalEngine
from .rules import Rule

EVTX_RAW = "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/"
MORDOR_RAW = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/"

# (source, path, rules we *expect* to fire). Expectations are hypotheses - the evaluation reports
# which ones were confirmed, so misses show up as honest coverage gaps instead of being hidden.
MANIFEST: list[dict] = [
    {"src": "evtx", "path": "Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx", "expect": ["win_proc_comsvcs_minidump"]},
    {"src": "evtx", "path": "Credential Access/sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx", "expect": ["win_acc_lsass_suspicious_access"]},
    {"src": "evtx", "path": "Credential Access/sysmon_10_11_lsass_memdump.evtx", "expect": ["win_acc_lsass_suspicious_access"]},
    {"src": "evtx", "path": "Execution/exec_sysmon_lobin_regsvr32_sct.evtx", "expect": ["win_proc_regsvr32_remote_scriptlet"]},
    {"src": "evtx", "path": "Execution/sysmon_mshta_sharpshooter_stageless_meterpreter.evtx", "expect": ["win_proc_mshta_remote_or_inline_script"]},
    {"src": "evtx", "path": "Lateral Movement/LM_Remote_Service02_7045.evtx", "expect": ["win_sys_service_install_suspicious_binary"]},
    {"src": "evtx", "path": "Persistence/Network_Service_Guest_added_to_admins_4732.evtx", "expect": ["win_sec_member_added_to_local_admins"]},
    {"src": "evtx", "path": "Persistence/sysmon_1_persist_bitsjob_SetNotifyCmdLine.evtx", "expect": ["win_proc_regsvr32_remote_scriptlet"], "note": "sample holds the BITS notify callback, not the bitsadmin command line; a regsvr32 scriptlet run is present"},
    {"src": "evtx", "path": "Execution/temp_scheduled_task_4698_4699.evtx", "expect": ["win_sec_scheduled_task_created_suspicious"]},
    {"src": "evtx", "path": "Lateral Movement/lateral_movement_startup_3_11.evtx", "expect": ["win_file_startup_folder_executable_drop"]},
    {"src": "evtx", "path": "Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx", "expect": ["win_reg_run_key_suspicious_value"]},
    {"src": "evtx", "path": "Defense Evasion/DE_104_system_log_cleared.evtx", "expect": [], "note": "System log cleared (EID 104): known gap - only Security 1102 is covered"},
    {"src": "mordor", "path": "credential_access/host/psh_lsass_memory_dump_comsvcs.zip", "expect": ["win_proc_comsvcs_minidump"]},
    {"src": "mordor", "path": "defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip", "expect": ["win_proc_mshta_remote_or_inline_script"]},
    {"src": "mordor", "path": "defense_evasion/host/empire_launcher_sct_regsvr32.zip", "expect": ["win_proc_regsvr32_remote_scriptlet"]},
    {"src": "mordor", "path": "defense_evasion/host/cmd_bitsadmin_download_psh_script.zip", "expect": ["win_proc_bitsadmin_transfer"]},
    {"src": "mordor", "path": "lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip", "expect": ["win_sys_service_install_suspicious_binary"]},
    {"src": "mordor", "path": "lateral_movement/host/schtask_create.zip", "expect": ["win_sec_scheduled_task_created_suspicious"]},
    {"src": "mordor", "path": "persistence/host/empire_persistence_registry_modification_run_keys_elevated_user.zip", "expect": ["win_reg_run_key_suspicious_value"]},
    {"src": "mordor", "path": "lateral_movement/host/empire_wmic_add_user_backdoor.zip", "expect": ["win_proc_net_user_add"]},
]

SYSMON_CATEGORY = {1: "process_creation", 3: "network_connection", 7: "image_load", 8: "create_remote_thread",
                   10: "process_access", 11: "file_event", 13: "registry_set", 22: "dns_query"}
PREFIXES = ("winlog.event_data.", "event_data.", "EventData.", "Event.EventData.", "winlog.")


def local_name(entry: dict) -> str:
    return entry["src"] + "__" + entry["path"].replace("/", "__").replace(" ", "_")


def download(entry: dict, dest: Path, session=None) -> Path:
    import requests
    session = session or requests
    out = dest / "raw" / local_name(entry)
    if out.exists() and out.stat().st_size:
        return out
    url = (EVTX_RAW if entry["src"] == "evtx" else MORDOR_RAW) + entry["path"].replace(" ", "%20")
    r = session.get(url, timeout=60)
    r.raise_for_status()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(r.content)
    return out


# ---------------------------------------------------------------------------------- readers
def read_evtx(path: Path) -> Iterator[dict]:
    import xml.etree.ElementTree as ET
    from Evtx.Evtx import Evtx
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    with Evtx(str(path)) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
            except ET.ParseError:
                continue
            sysn = root.find("e:System", ns)
            if sysn is None:
                continue
            ev: dict[str, Any] = {
                "EventID": (sysn.findtext("e:EventID", default="0", namespaces=ns) or "0").strip(),
                "Channel": sysn.findtext("e:Channel", default="", namespaces=ns),
                "Computer": sysn.findtext("e:Computer", default="", namespaces=ns),
            }
            tc = sysn.find("e:TimeCreated", ns)
            if tc is not None:
                ev["UtcTime"] = tc.get("SystemTime", "")
            data = root.find("e:EventData", ns)
            if data is not None:
                for d in data.findall("e:Data", ns):
                    if d.get("Name"):
                        ev[d.get("Name")] = d.text or ""
            yield ev


def read_mordor(path: Path, max_events: int = 60000) -> Iterator[dict]:
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            with z.open(name) as fh:
                for i, line in enumerate(io.TextIOWrapper(fh, encoding="utf-8", errors="replace")):
                    if i >= max_events:
                        return
                    line = line.strip()
                    if line:
                        try:
                            yield json.loads(line)
                        except json.JSONDecodeError:
                            continue


# ---------------------------------------------------------------------------------- normalisation
def normalize(raw: dict) -> dict | None:
    """Map a raw EVTX/Mordor event onto DetectForge's flat schema and add logsource routing fields."""
    flat = flatten(raw)
    ev: dict[str, Any] = {}
    for k, v in flat.items():
        for p in PREFIXES:
            if k.startswith(p):
                k = k[len(p):]
                break
        if v is not None and v != "":
            ev.setdefault(k, v)
    eid = ev.get("EventID", ev.get("event_id", ev.get("EventCode")))
    try:
        eid = int(str(eid).strip())
    except (TypeError, ValueError):
        return None
    ev["EventID"] = eid
    channel = str(ev.get("Channel") or ev.get("channel") or ev.get("log_name") or "")
    ev["Channel"] = channel
    ev["_product"] = "windows"
    low = channel.lower()
    if "sysmon" in low:
        ev["_service"] = "sysmon"
        if eid in SYSMON_CATEGORY:
            ev["_category"] = SYSMON_CATEGORY[eid]
    elif low == "security":
        ev["_service"] = "security"
        if eid == 4688:  # expose the Security process-creation event with Sysmon-style names
            ev["_category"] = "process_creation"
            ev.setdefault("Image", ev.get("NewProcessName"))
            ev.setdefault("ParentImage", ev.get("ParentProcessName"))
    elif low == "system":
        ev["_service"] = "system"
    else:
        ev["_service"] = low or "unknown"
    return {k: v for k, v in ev.items() if v is not None}


def load_events(path: Path, entry: dict, limit: int = 60000) -> list[dict]:
    reader = read_evtx(path) if entry["src"] == "evtx" else read_mordor(path, limit)
    out = []
    for raw in reader:
        n = normalize(raw)
        if n:
            out.append(n)
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------------- evaluation
def evaluate_dataset(events: list[dict], rules: list[Rule]) -> dict[str, dict]:
    engine = LocalEngine(events)
    try:
        res = {}
        for r in rules:
            if r.product != "windows":
                continue
            ids = engine.match(r)
            if ids:
                res[r.stem] = {"hits": len(ids), "example": {k: events[ids[0]].get(k) for k in sorted(r.fields)}}
        return res
    finally:
        engine.close()
