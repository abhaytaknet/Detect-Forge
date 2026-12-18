"""Fixture specs: Linux ld.so / base64 process rules plus file, network and auth rules (part B)."""
from ..builders import lauth, lfile, lnet, lproc

B64 = "ZWNobyAnaGFja2VkJyA+IC90bXAvcHduZWQ="

SPECS = {
    "lnx_proc_ld_preload_hijack": {
        "pos": [
            lproc("/bin/bash", "bash -c 'echo /tmp/evil.so > /etc/ld.so.preload'", user="root"),
            lproc("/usr/bin/env", "env LD_PRELOAD=/tmp/hook.so /usr/bin/ssh host"),
            lproc("/bin/sh", 'sh -c "LD_PRELOAD=/dev/shm/x.so ./app"'),
            lproc("/usr/bin/tee", "tee -a /etc/ld.so.preload", user="root"),
        ],
        "neg": [
            lproc("/usr/bin/cat", "cat /etc/ld.so.preload"),
            lproc("/usr/sbin/ldconfig", "ldconfig"),
            lproc("/usr/bin/ls", "ls -l /etc/ld.so.preload"),
            lproc("/usr/bin/env", "env LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2 ./server"),
        ],
    },
    "lnx_proc_base64_decode_to_shell": {
        "pos": [
            lproc("/bin/bash", f'bash -c "echo {B64} | base64 -d | bash"'),
            lproc("/bin/sh", f"sh -c 'echo {B64} | base64 --decode | sh'", user="www-data"),
            lproc("/bin/bash", "bash -c 'base64 -d /tmp/p.b64 | sudo bash'"),
        ],
        "neg": [
            lproc("/usr/bin/base64", "base64 -d key.b64 > key.bin"),
            lproc("/bin/bash", "bash -c 'echo aGk= | base64 -d'"),
            lproc("/bin/bash", "bash -c 'base64 -d file.b64 | sha256sum'"),
            lproc("/bin/bash", "bash -c 'cat x.b64 | base64 -d | tar xz'"),
        ],
    },
    "lnx_file_cron_directory_write": {
        "pos": [
            lfile("/etc/cron.d/update", "/bin/bash"),
            lfile("/var/spool/cron/crontabs/root", "/usr/bin/python3"),
            lfile("/etc/crontab", "/usr/bin/tee"),
            lfile("/etc/cron.hourly/x", "/usr/bin/curl", user="www-data"),
        ],
        "neg": [
            lfile("/etc/cron.d/sysstat", "/usr/bin/dpkg"),
            lfile("/etc/cron.daily/logrotate", "/usr/bin/apt"),
            lfile("/var/spool/cron/crontabs/root", "/usr/sbin/cron"),
            lfile("/etc/cronjob-notes.txt", "/usr/bin/vim"),
        ],
    },
    "lnx_file_ssh_authorized_keys_modified": {
        "pos": [
            lfile("/root/.ssh/authorized_keys", "/bin/bash"),
            lfile("/home/deploy/.ssh/authorized_keys", "/usr/bin/vim", user="deploy"),
            lfile("/home/www-data/.ssh/authorized_keys2", "/usr/bin/python3", user="www-data"),
            lfile("/home/alice/.ssh/authorized_keys", "/usr/bin/curl", user="alice"),
        ],
        "neg": [
            lfile("/home/alice/.ssh/authorized_keys", "/usr/bin/ssh-copy-id", user="alice"),
            lfile("/home/bob/.ssh/authorized_keys", "/usr/sbin/sshd", user="root"),
            lfile("/home/alice/.ssh/known_hosts", "/usr/bin/ssh", user="alice"),
            lfile("/home/alice/.ssh/id_rsa.pub", "/usr/bin/ssh-keygen", user="alice"),
        ],
    },
    "lnx_file_systemd_unit_created": {
        "pos": [
            lfile("/etc/systemd/system/update-helper.service", "/bin/bash"),
            lfile("/etc/systemd/system/sysmon.service", "/usr/bin/python3"),
            lfile("/usr/lib/systemd/system/x.service", "/usr/bin/curl"),
            lfile("/etc/systemd/user/y.service", "/usr/bin/tee", user="alice"),
        ],
        "neg": [
            lfile("/etc/systemd/system/nginx.service", "/usr/bin/dpkg"),
            lfile("/etc/systemd/system/multi-user.target.wants/nginx.service", "/usr/bin/systemctl"),
            lfile("/etc/systemd/system/override.conf", "/usr/bin/vim"),
            lfile("/etc/hosts", "/usr/bin/vim"),
        ],
    },
    "lnx_net_tmp_binary_outbound": {
        "pos": [
            lnet("/tmp/.x/agent", "203.0.113.50", 443),
            lnet("/dev/shm/kworker", "198.51.100.7", 8080),
            lnet("/var/tmp/.cache", "192.0.2.44", 4444),
            lnet("/tmp/ld", "198.51.100.9", 53),
        ],
        "neg": [
            lnet("/usr/bin/curl", "93.184.216.34", 443),
            lnet("/tmp/build/test-server", "10.0.4.20", 8080),
            lnet("/tmp/test-listener", "203.0.113.5", 9000, Initiated="false"),
            lnet("/opt/app/bin/agent", "203.0.113.50", 443),
        ],
    },
    "lnx_auth_root_ssh_password_login": {
        "pos": [
            lauth("Accepted password for root from 203.0.113.50 port 51122 ssh2"),
            lauth("Accepted keyboard-interactive/pam for root from 198.51.100.7 port 4422 ssh2"),
            lauth("Accepted password for root from 192.0.2.44 port 22022 ssh2"),
        ],
        "neg": [
            lauth("Accepted publickey for root from 10.0.4.12 port 51234 ssh2: RSA SHA256:abc"),
            lauth("Accepted password for alice from 10.0.8.31 port 40022 ssh2"),
            lauth("Failed password for root from 203.0.113.50 port 33210 ssh2"),
            lauth("Accepted password for root from 10.0.4.9 port 22 ssh2", program="login"),
        ],
    },
}
