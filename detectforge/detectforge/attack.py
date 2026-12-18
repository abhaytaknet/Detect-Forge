"""Curated subset of MITRE ATT&CK Enterprise used for coverage maths and the heatmap.

The catalogue deliberately contains the techniques that are realistically observable in
endpoint/auth telemetry (not the whole matrix). Technique IDs and names follow ATT&CK
Enterprise; this is a hand-maintained subset, see README "Limitations".
"""
from __future__ import annotations

TACTICS = [
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]
TACTIC_IDS = [t for t, _ in TACTICS]

# tactics | parent id | name | sub-techniques as 001=Name;002=Name
_RAW = """
initial-access|T1566|Phishing|001=Spearphishing Attachment;002=Spearphishing Link
initial-access|T1190|Exploit Public-Facing Application|
initial-access,persistence|T1133|External Remote Services|
initial-access,persistence,privilege-escalation,defense-evasion|T1078|Valid Accounts|001=Default Accounts;002=Domain Accounts;003=Local Accounts
initial-access|T1195|Supply Chain Compromise|
initial-access,lateral-movement|T1091|Replication Through Removable Media|
execution|T1059|Command and Scripting Interpreter|001=PowerShell;003=Windows Command Shell;004=Unix Shell;005=Visual Basic;006=Python;007=JavaScript
execution|T1047|Windows Management Instrumentation|
execution,persistence,privilege-escalation|T1053|Scheduled Task/Job|002=At;003=Cron;005=Scheduled Task
execution|T1204|User Execution|001=Malicious Link;002=Malicious File
execution|T1569|System Services|002=Service Execution
execution|T1106|Native API|
persistence,privilege-escalation|T1547|Boot or Logon Autostart Execution|001=Registry Run Keys / Startup Folder
persistence,privilege-escalation|T1543|Create or Modify System Process|002=Systemd Service;003=Windows Service
persistence|T1136|Create Account|001=Local Account;002=Domain Account
persistence|T1098|Account Manipulation|001=Additional Cloud Credentials;004=SSH Authorized Keys
persistence,privilege-escalation|T1546|Event Triggered Execution|003=Windows Management Instrumentation Event Subscription
persistence|T1505|Server Software Component|003=Web Shell
persistence,privilege-escalation,defense-evasion|T1574|Hijack Execution Flow|006=Dynamic Linker Hijacking
privilege-escalation,defense-evasion|T1548|Abuse Elevation Control Mechanism|001=Setuid and Setgid;002=Bypass User Account Control;003=Sudo and Sudo Caching
privilege-escalation|T1068|Exploitation for Privilege Escalation|
defense-evasion,privilege-escalation|T1055|Process Injection|008=Ptrace System Calls
defense-evasion|T1070|Indicator Removal|001=Clear Windows Event Logs;003=Clear Command History;004=File Deletion
defense-evasion|T1027|Obfuscated Files or Information|
defense-evasion|T1140|Deobfuscate/Decode Files or Information|
defense-evasion|T1218|System Binary Proxy Execution|005=Mshta;010=Regsvr32;011=Rundll32
defense-evasion|T1562|Impair Defenses|001=Disable or Modify Tools;004=Disable or Modify System Firewall
defense-evasion|T1036|Masquerading|005=Match Legitimate Name or Location
defense-evasion|T1112|Modify Registry|
defense-evasion,persistence|T1197|BITS Jobs|
defense-evasion|T1564|Hide Artifacts|001=Hidden Files and Directories
credential-access|T1003|OS Credential Dumping|001=LSASS Memory;002=Security Account Manager;003=NTDS;008=/etc/passwd and /etc/shadow
credential-access|T1110|Brute Force|001=Password Guessing;003=Password Spraying
credential-access|T1552|Unsecured Credentials|001=Credentials In Files
credential-access|T1558|Steal or Forge Kerberos Tickets|003=Kerberoasting
credential-access|T1555|Credentials from Password Stores|
discovery|T1087|Account Discovery|001=Local Account;002=Domain Account
discovery|T1082|System Information Discovery|
discovery|T1083|File and Directory Discovery|
discovery|T1018|Remote System Discovery|
discovery|T1033|System Owner/User Discovery|
discovery|T1057|Process Discovery|
discovery|T1069|Permission Groups Discovery|001=Local Groups;002=Domain Groups
discovery|T1016|System Network Configuration Discovery|
lateral-movement|T1021|Remote Services|001=Remote Desktop Protocol;002=SMB/Windows Admin Shares;004=SSH;006=Windows Remote Management
lateral-movement|T1570|Lateral Tool Transfer|
collection|T1005|Data from Local System|
collection|T1560|Archive Collected Data|001=Archive via Utility
collection|T1113|Screen Capture|
collection|T1056|Input Capture|001=Keylogging
command-and-control|T1071|Application Layer Protocol|001=Web Protocols;004=DNS
command-and-control|T1105|Ingress Tool Transfer|
command-and-control|T1571|Non-Standard Port|
command-and-control|T1572|Protocol Tunneling|
command-and-control|T1095|Non-Application Layer Protocol|
command-and-control|T1090|Proxy|
command-and-control|T1573|Encrypted Channel|
exfiltration|T1041|Exfiltration Over C2 Channel|
exfiltration|T1048|Exfiltration Over Alternative Protocol|
exfiltration|T1567|Exfiltration Over Web Service|
impact|T1486|Data Encrypted for Impact|
impact|T1490|Inhibit System Recovery|
impact|T1489|Service Stop|
impact|T1485|Data Destruction|
impact|T1496|Resource Hijacking|
impact|T1529|System Shutdown/Reboot|
"""

TECHNIQUES: dict[str, dict] = {}
for _line in _RAW.strip().splitlines():
    _tac, _tid, _name, _subs = _line.split("|")
    _subdict = {}
    for _s in filter(None, _subs.split(";")):
        _n, _nm = _s.split("=", 1)
        _subdict[f"{_tid}.{_n}"] = _nm
    TECHNIQUES[_tid] = {"id": _tid, "name": _name, "tactics": _tac.split(","), "subs": _subdict}


def parent_of(tid: str) -> str:
    return tid.split(".")[0]


def is_known(tid: str) -> bool:
    p = TECHNIQUES.get(parent_of(tid))
    if p is None:
        return False
    return "." not in tid or tid in p["subs"]


def technique_name(tid: str) -> str:
    p = TECHNIQUES.get(parent_of(tid))
    if not p:
        return tid
    if "." in tid:
        return f"{p['name']}: {p['subs'].get(tid, tid)}"
    return p["name"]


def tactics_of(tid: str) -> list[str]:
    p = TECHNIQUES.get(parent_of(tid))
    return list(p["tactics"]) if p else []
