"""Event builders and benign-noise generators used to synthesize fixtures.

Events use a flat, Sysmon-style schema. Three routing fields are added to every event:
`_product`, `_category`, `_service` (the Sigma logsource it belongs to).
"""
from __future__ import annotations

import random
from typing import Callable

WIN_HOSTS = ["WS-ACCT-014", "WS-DEV-022", "SRV-FILE-01", "WS-HR-007", "WS-SALES-031", "SRV-APP-02"]
WIN_USERS = ["CORP\\alice", "CORP\\bob", "CORP\\carol", "CORP\\dave", "CORP\\erin"]
LNX_HOSTS = ["web-01", "web-02", "db-01", "build-03", "bastion-01"]
LNX_USERS = ["alice", "bob", "deploy", "www-data", "root", "postgres"]

SYSMON = "Microsoft-Windows-Sysmon/Operational"
EXPLORER = r"C:\Windows\explorer.exe"
CMD = r"C:\Windows\System32\cmd.exe"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _base(product: str, category: str | None, service: str | None, **kw) -> dict:
    ev: dict = {"_product": product}
    if category:
        ev["_category"] = category
    if service:
        ev["_service"] = service
    ev.update({k: v for k, v in kw.items() if v is not None})
    return ev


# ------------------------------------------------------------------ Windows (Sysmon)
def wproc(image: str, cmd: str, parent: str = EXPLORER, user: str = "CORP\\alice",
          pcmd: str | None = None, orig: str | None = None, **kw) -> dict:
    base = image.replace("/", "\\").rsplit("\\", 1)[-1]
    return _base("windows", "process_creation", "sysmon", EventID=1, Channel=SYSMON, User=user,
                 Image=image, CommandLine=cmd, ParentImage=parent,
                 ParentCommandLine=pcmd or parent, OriginalFileName=orig or base,
                 IntegrityLevel="Medium", **kw)


def wreg(target: str, details: str, image: str = EXPLORER, user: str = "CORP\\alice", **kw) -> dict:
    return _base("windows", "registry_set", "sysmon", EventID=13, Channel=SYSMON, EventType="SetValue",
                 TargetObject=target, Details=details, Image=image, User=user, **kw)


def wfile(path: str, image: str = EXPLORER, user: str = "CORP\\alice", **kw) -> dict:
    return _base("windows", "file_event", "sysmon", EventID=11, Channel=SYSMON, TargetFilename=path,
                 Image=image, User=user, **kw)


def wnet(image: str, dst_ip: str, dst_port: int, user: str = "CORP\\alice", Initiated: str = "true", **kw) -> dict:
    return _base("windows", "network_connection", "sysmon", EventID=3, Channel=SYSMON, Image=image,
                 DestinationIp=dst_ip, DestinationPort=dst_port, Protocol="tcp", Initiated=Initiated,
                 User=user, **kw)


def wacc(source: str, target: str, access: str, **kw) -> dict:
    return _base("windows", "process_access", "sysmon", EventID=10, Channel=SYSMON, SourceImage=source,
                 TargetImage=target, GrantedAccess=access, **kw)


def wsec(event_id: int, **kw) -> dict:
    return _base("windows", None, "security", EventID=event_id, Channel="Security", **kw)


def wsys(event_id: int, **kw) -> dict:
    return _base("windows", None, "system", EventID=event_id, Channel="System", **kw)


# ------------------------------------------------------------------ Linux
def lproc(image: str, cmd: str, parent: str = "/bin/bash", user: str = "alice", **kw) -> dict:
    return _base("linux", "process_creation", None, Image=image, CommandLine=cmd, ParentImage=parent,
                 User=user, **kw)


def lfile(path: str, image: str, user: str = "root", **kw) -> dict:
    return _base("linux", "file_event", None, TargetFilename=path, Image=image, User=user, **kw)


def lnet(image: str, dst_ip: str, dst_port: int, user: str = "alice", Initiated: str = "true", **kw) -> dict:
    return _base("linux", "network_connection", None, Image=image, DestinationIp=dst_ip,
                 DestinationPort=dst_port, Protocol="tcp", Initiated=Initiated, User=user, **kw)


def lauth(message: str, program: str = "sshd", **kw) -> dict:
    return _base("linux", None, "auth", program=program, message=message, **kw)


# ------------------------------------------------------------------ benign noise
Gen = Callable[[random.Random], dict]


def _pick(rng: random.Random, seq):
    return seq[rng.randrange(len(seq))]


def _w_proc(rng: random.Random) -> dict:
    t = _pick(rng, [
        (r"C:\Windows\System32\svchost.exe", "svchost.exe -k netsvcs -p -s Schedule", r"C:\Windows\System32\services.exe"),
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe --type=renderer --lang=en-US", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        (r"C:\Windows\System32\notepad.exe", r"notepad.exe C:\Users\alice\Documents\todo.txt", EXPLORER),
        (CMD, r"cmd.exe /c dir C:\Users\alice\Downloads", EXPLORER),
        (r"C:\Windows\System32\ipconfig.exe", "ipconfig /all", CMD),
        (r"C:\Windows\System32\PING.EXE", "ping 8.8.8.8", CMD),
        (POWERSHELL, "powershell.exe -NoProfile -Command Get-Date", EXPLORER),
        (r"C:\Windows\System32\taskhostw.exe", "taskhostw.exe", r"C:\Windows\System32\svchost.exe"),
        (r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", r"WINWORD.EXE /n C:\Users\bob\Documents\report.docx", EXPLORER),
        (r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE", "OUTLOOK.EXE", EXPLORER),
        (r"C:\Windows\System32\msiexec.exe", r"msiexec.exe /i C:\ProgramData\Corp\agent.msi /qn", r"C:\Windows\System32\services.exe"),
        (r"C:\Program Files\Git\cmd\git.exe", "git.exe status", CMD),
        (r"C:\Program Files\Microsoft VS Code\Code.exe", "Code.exe --type=gpu-process", r"C:\Program Files\Microsoft VS Code\Code.exe"),
        (r"C:\Python311\python.exe", "python.exe manage.py runserver", CMD),
        (r"C:\Windows\System32\tasklist.exe", "tasklist /fi \"imagename eq chrome.exe\"", CMD),
        (r"C:\Windows\System32\wbem\WmiPrvSE.exe", r"C:\Windows\system32\wbem\wmiprvse.exe -secured -Embedding", r"C:\Windows\System32\svchost.exe"),
        (r"C:\Windows\System32\conhost.exe", r"conhost.exe 0xffffffff -ForceV1", CMD),
        (r"C:\Windows\System32\hostname.exe", "hostname", CMD),
    ])
    return wproc(t[0], t[1], parent=t[2], user=_pick(rng, WIN_USERS), ProcessId=rng.randrange(1000, 9000))


def _w_reg(rng: random.Random) -> dict:
    t = _pick(rng, [
        (r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.docx", "Binary Data", EXPLORER),
        (r"HKLM\System\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{9A3F}\DhcpIPAddress", "10.20.4.17", r"C:\Windows\System32\svchost.exe"),
        (r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive", r'"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background', r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDriveSetup.exe"),
        (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth", r"C:\Windows\system32\SecurityHealthSystray.exe", r"C:\Windows\System32\svchost.exe"),
        (r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Control Panel\Desktop\WallPaper", r"C:\Windows\Web\Wallpaper\Windows\img0.jpg", EXPLORER),
        (r"HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\LastSignatureUpdate", "DWORD (0x66f1a2b3)", r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"),
        (r"HKU\S-1-5-21-1004336348-1177238915-682003330-1001\Software\Google\Chrome\BLBeacon\state", "DWORD (0x00000001)", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
    ])
    return wreg(t[0], t[1], image=t[2], user=_pick(rng, WIN_USERS))


def _w_file(rng: random.Random) -> dict:
    t = _pick(rng, [
        (r"C:\Users\alice\Documents\report.docx", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
        (r"C:\Users\bob\Downloads\invoice.pdf", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        (r"C:\Windows\Temp\MpCmdRun.log", r"C:\ProgramData\Microsoft\Windows Defender\Platform\MpCmdRun.exe"),
        (r"C:\Users\carol\AppData\Local\Temp\chrome_installer.log", r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        (r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Accessories\Notepad.lnk", r"C:\Windows\System32\msiexec.exe"),
        (r"C:\Users\dave\Desktop\notes.txt", r"C:\Windows\System32\notepad.exe"),
        (r"C:\Windows\System32\winevt\Logs\Application.evtx", r"C:\Windows\System32\svchost.exe"),
        (r"C:\Users\erin\source\repos\app\build\out.dll", r"C:\Program Files\Microsoft VS Code\Code.exe"),
    ])
    return wfile(t[0], image=t[1], user=_pick(rng, WIN_USERS))


def _w_net(rng: random.Random) -> dict:
    t = _pick(rng, [
        (r"C:\Program Files\Google\Chrome\Application\chrome.exe", "142.250.74.110", 443),
        (r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE", "52.96.108.2", 443),
        (r"C:\Windows\System32\svchost.exe", "13.107.4.50", 80),
        (r"C:\Windows\System32\svchost.exe", "10.20.0.10", 53),
        (r"C:\Program Files\Microsoft VS Code\Code.exe", "140.82.112.4", 443),
        (r"C:\Windows\System32\svchost.exe", "10.20.0.5", 445),
        (r"C:\Program Files\Mozilla Firefox\firefox.exe", "151.101.1.69", 443),
        (r"C:\Windows\System32\mstsc.exe", "10.20.8.40", 3389),
    ])
    return wnet(t[0], t[1], t[2], user=_pick(rng, WIN_USERS))


def _w_acc(rng: random.Random) -> dict:
    t = _pick(rng, [
        (r"C:\Windows\System32\csrss.exe", r"C:\Windows\System32\lsass.exe", "0x1000"),
        (r"C:\Windows\System32\wininit.exe", r"C:\Windows\System32\lsass.exe", "0x1fffff"),
        (r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2402.7-0\MsMpEng.exe", r"C:\Windows\System32\lsass.exe", "0x1010"),
        (r"C:\Windows\System32\svchost.exe", r"C:\Windows\System32\lsass.exe", "0x1000"),
        (r"C:\Windows\System32\taskmgr.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", "0x1410"),
        (EXPLORER, r"C:\Windows\System32\notepad.exe", "0x1fffff"),
    ])
    return wacc(t[0], t[1], t[2])


def _w_sec(rng: random.Random) -> dict:
    t = _pick(rng, [
        wsec(4624, TargetUserName="alice", LogonType=2, IpAddress="-"),
        wsec(4624, TargetUserName="bob", LogonType=3, IpAddress="10.20.4.17"),
        wsec(4634, TargetUserName="carol", LogonType=3),
        wsec(4688, NewProcessName=r"C:\Windows\System32\svchost.exe", CommandLine="-"),
        wsec(4672, SubjectUserName="SYSTEM"),
        wsec(4798, TargetUserName="dave", SubjectUserName="dave"),
        wsec(4776, TargetUserName="erin", Workstation="WS-HR-007"),
        wsec(4698, TaskName="\\Microsoft\\Windows\\UpdateOrchestrator\\Reboot", SubjectUserName="SYSTEM",
             TaskContent="<Task><Actions><Exec><Command>C:\\Windows\\System32\\MusNotification.exe</Command></Exec></Actions></Task>"),
        wsec(4732, TargetUserName="Remote Desktop Users", SubjectUserName="helpdesk", MemberSid="S-1-5-21-1-2-3-1105"),
    ])
    return dict(t)


def _w_sys(rng: random.Random) -> dict:
    t = _pick(rng, [
        wsys(7036, ServiceName="Windows Update", State="running"),
        wsys(7045, ServiceName="Google Update Service", ImagePath=r'"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe" /svc', ServiceType="user mode service", StartType="auto start"),
        wsys(7040, ServiceName="BITS", State="demand start"),
        wsys(6005, Message="The Event log service was started."),
        wsys(7036, ServiceName="Print Spooler", State="stopped"),
    ])
    return dict(t)


def _l_proc(rng: random.Random) -> dict:
    t = _pick(rng, [
        ("/usr/bin/ls", "ls -la /var/log", "/bin/bash"),
        ("/usr/bin/apt", "apt update", "/bin/bash"),
        ("/usr/bin/git", "git pull origin main", "/bin/bash"),
        ("/usr/bin/python3", "python3 manage.py migrate", "/bin/bash"),
        ("/usr/bin/curl", "curl -s https://api.example.com/health", "/bin/bash"),
        ("/usr/bin/systemctl", "systemctl status nginx", "/bin/bash"),
        ("/usr/bin/vim", "vim /etc/nginx/nginx.conf", "/bin/bash"),
        ("/usr/bin/grep", "grep -r ERROR /var/log/app", "/bin/bash"),
        ("/usr/bin/ssh", "ssh deploy@10.0.4.12", "/bin/bash"),
        ("/usr/bin/docker", "docker ps -a", "/bin/bash"),
        ("/usr/sbin/nginx", "nginx -g daemon off;", "/usr/bin/containerd-shim"),
        ("/usr/bin/tar", "tar czf /backup/site.tgz /var/www", "/bin/bash"),
        ("/usr/bin/cat", "cat /var/log/syslog", "/bin/bash"),
        ("/usr/bin/df", "df -h", "/bin/bash"),
        ("/usr/bin/ps", "ps aux", "/bin/bash"),
        ("/usr/bin/sudo", "sudo systemctl restart nginx", "/bin/bash"),
        ("/usr/bin/wget", "wget https://releases.example.com/app-1.2.tar.gz -O /tmp/app.tgz", "/bin/bash"),
        ("/usr/sbin/cron", "cron -f", "/sbin/init"),
    ])
    return lproc(t[0], t[1], parent=t[2], user=_pick(rng, LNX_USERS), pid=rng.randrange(1000, 30000))


def _l_file(rng: random.Random) -> dict:
    t = _pick(rng, [
        ("/var/log/syslog", "/usr/sbin/rsyslogd"),
        ("/var/log/nginx/access.log", "/usr/sbin/nginx"),
        ("/home/alice/notes.txt", "/usr/bin/vim"),
        ("/etc/hostname", "/usr/bin/hostnamectl"),
        ("/var/lib/dpkg/status", "/usr/bin/dpkg"),
        ("/tmp/build.log", "/usr/bin/make"),
        ("/etc/nginx/sites-enabled/default", "/usr/bin/vim"),
        ("/var/www/html/index.html", "/usr/bin/rsync"),
    ])
    return lfile(t[0], t[1], user=_pick(rng, LNX_USERS))


def _l_net(rng: random.Random) -> dict:
    t = _pick(rng, [
        ("/usr/bin/curl", "93.184.216.34", 443),
        ("/usr/sbin/nginx", "10.0.4.20", 5432),
        ("/usr/bin/ssh", "10.0.4.12", 22),
        ("/usr/bin/apt", "151.101.2.132", 80),
        ("/usr/bin/python3", "52.84.150.12", 443),
        ("/usr/bin/git", "140.82.113.3", 443),
    ])
    return lnet(t[0], t[1], t[2], user=_pick(rng, LNX_USERS))


def _l_auth(rng: random.Random) -> dict:
    t = _pick(rng, [
        "Accepted publickey for deploy from 10.0.4.12 port 51234 ssh2: RSA SHA256:abc",
        "Accepted password for alice from 10.0.8.31 port 40022 ssh2",
        "pam_unix(sudo:session): session opened for user root by alice(uid=1000)",
        "Failed password for invalid user admin from 203.0.113.50 port 33210 ssh2",
        "Received disconnect from 10.0.4.12 port 51234:11: disconnected by user",
        "pam_unix(cron:session): session closed for user root",
        "Connection closed by authenticating user bob 10.0.8.40 port 50100 [preauth]",
    ])
    return lauth(t, program=_pick(rng, ["sshd", "sudo", "CRON"]))


NOISE: dict[str, Gen] = {
    "windows/process_creation/-": _w_proc,
    "windows/registry_set/-": _w_reg,
    "windows/file_event/-": _w_file,
    "windows/network_connection/-": _w_net,
    "windows/process_access/-": _w_acc,
    "windows/-/security": _w_sec,
    "windows/-/system": _w_sys,
    "linux/process_creation/-": _l_proc,
    "linux/file_event/-": _l_file,
    "linux/network_connection/-": _l_net,
    "linux/-/auth": _l_auth,
}


def logsource_key_of(ev: dict) -> str:
    return "/".join([ev.get("_product", "-"), ev.get("_category", "-"), ev.get("_service", "-")]) \
        if "_category" in ev else "/".join([ev.get("_product", "-"), "-", ev.get("_service", "-")])
