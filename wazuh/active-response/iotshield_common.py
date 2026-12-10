# /var/ossec/active-response/bin/iotshield_common.py  (modul bersama)
# Source: IoT Shield jobsheet, Lampiran Kode A. Reference code by the MK2 subject teacher,
# published with permission. Rebuilt from a Markdown conversion of the jobsheet PDF: code unchanged,
# blank lines restored.
import sys, json, datetime, subprocess, ipaddress, os

LOG_FILE   = "/var/ossec/logs/active-responses.log"
WHITELIST  = "/var/ossec/etc/lists/iotshield_whitelist.txt"
SSH_KEY    = "/var/ossec/.ssh/mikrotik_key"
MIKROTIK   = "10.10.10.1"
MK_USER    = "wazuh-ar"
IOT_SUBNET = "10.10.30.0/24"     # asal IP di sini -> aksi = isolasi perangkat
TG_TOKEN = ""                    # (opsional) token bot Telegram
TG_CHAT  = ""                    # (opsional) chat id


def log(msg):
    ts = datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
    with open(LOG_FILE, "a") as f:
        f.write("%s iotshield: %s\n" % (ts, msg))


def read_stdin():
    try:    return json.loads(sys.stdin.readline())
    except Exception as e:
        log("gagal parse JSON: %s" % e); sys.exit(1)


def get_srcip(d):
    return d.get("parameters", {}).get("alert", {}).get("data", {}).get("srcip")


def is_whitelisted(ip):
    if not os.path.exists(WHITELIST): return False
    try:    addr = ipaddress.ip_address(ip)
    except ValueError: return False
    with open(WHITELIST) as f:
        for line in f:
            line = line.split("#")[0].strip()
            if not line: continue
            try:
                if addr in ipaddress.ip_network(line, strict=False): return True
            except ValueError: continue
    return False


def is_iot_device(ip):
    try:    return ipaddress.ip_address(ip) in ipaddress.ip_network(IOT_SUBNET)
    except ValueError: return False


def ssh(cmd):
    full = ["ssh","-i",SSH_KEY,"-o","StrictHostKeyChecking=no",
            "-o","ConnectTimeout=10","%s@%s" % (MK_USER, MIKROTIK), cmd]
    r = subprocess.run(full, capture_output=True, text=True, timeout=20)
    if r.returncode != 0: log("SSH error rc=%s: %s" % (r.returncode, r.stderr.strip()))
    return r.returncode


def addr_add(lst, ip, timeout, comment):
    return ssh('/ip firewall address-list add list=%s address=%s timeout=%s comment="%s"'
               % (lst, ip, timeout, comment))


def addr_remove(lst, ip):
    return ssh(':foreach i in=[/ip firewall address-list find list=%s address=%s] '
               'do={/ip firewall address-list remove $i}' % (lst, ip))


def notify(text):
    if not TG_TOKEN or not TG_CHAT: return
    url = "https://api.telegram.org/bot%s/sendMessage" % TG_TOKEN
    subprocess.run(["curl","-s","-X","POST",url,"-d","chat_id=%s" % TG_CHAT,
                    "-d","text=%s" % text], capture_output=True, timeout=15)
