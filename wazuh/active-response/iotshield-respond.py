#!/usr/bin/env python3
# /var/ossec/active-response/bin/iotshield-respond.py
# Satu logika respons untuk S1 (blokir penyerang) & S2 (isolasi perangkat)
# Source: IoT Shield jobsheet, Lampiran Kode B. Reference code by the MK2 subject teacher,
# published with permission. Rebuilt from a Markdown conversion of the jobsheet PDF: code unchanged,
# blank lines restored.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from iotshield_common import (read_stdin, get_srcip, is_whitelisted,
                              is_iot_device, log, addr_add, addr_remove, notify)


def main():
    data  = read_stdin()
    cmd   = data.get("command")
    alert = data.get("parameters", {}).get("alert", {})
    ip    = get_srcip(data)
    level = int(alert.get("rule", {}).get("level", 0))
    rid   = alert.get("rule", {}).get("id", "?")
    if not ip:
        log("srcip kosong, keluar"); sys.exit(0)
    if is_whitelisted(ip):                       # (1) whitelist selalu didahulukan
        log("SKIP %s (whitelist) rule=%s" % (ip, rid)); sys.exit(0)
    if is_iot_device(ip):                        # (2) jenis aksi dari asal IP
        lst, verb = "iot_quarantine", "ISOLASI-PERANGKAT"
    else:
        lst, verb = "wazuh_block", "BLOKIR-PENYERANG"
    if level >= 12:                              # (3) tier dari level alert
        timeout, tier = "1h", "TIER-3"
    else:
        timeout, tier = "10m", "TIER-2"
    if cmd == "add":
        addr_add(lst, ip, timeout, "IoTShield %s" % tier)
        log("%s %s %s timeout=%s rule=%s level=%s" % (verb, tier, ip, timeout, rid, level))
        if level >= 12:
            notify("[IoT Shield] %s (%s) pada %s | rule %s level %s | %s"
                   % (verb, tier, ip, rid, level, timeout))
    elif cmd == "delete":
        addr_remove(lst, ip); log("RELEASE %s dari %s" % (ip, lst))


main()
