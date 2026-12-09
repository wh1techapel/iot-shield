# Reference code and the lab as built

The code in this repository is the jobsheet's reference implementation. The lab ran an adapted version, and the
scripts that ran on the mini PC were lost when it was rebuilt in November 2026. This page lists what the surviving
screenshots show about the differences, and the weak points I found when reviewing the reference code.

## Differences visible in the screenshots

**Router.** The jobsheet uses an RB951 with built-in Wi-Fi. The lab used an RB2011UiAS-RM with two Tenda AC6 access
points. See [lab-setup.md](lab-setup.md).

**Firewall.** [The firewall screenshot](evidence/job2-mikrotik-firewall-as-built.png) shows these rules, which differ
from [`02_firewall_ar.rsc`](../mikrotik/02_firewall_ar.rsc):

| Topic | Reference script | Lab router |
|---|---|---|
| Block attacker | forward chain from `wazuh_block`, and input chain from `wazuh_block` | forward chain, both from and to `wazuh_block` |
| MQTT allowed from | 10.10.30.10 only | the whole 10.10.30.0/24 |
| DNS allowed | UDP | UDP and TCP |
| Default-deny log prefix | `IOT-ANOMALY` | `IOT-DENY` |

The reference decoder matches `IOT-ANOMALY`. With the `IOT-DENY` prefix it would not match live router logs, unless
the decoder was changed too. No screenshot shows the decoder that ran. The `wazuh-logtest` screenshot uses the
jobsheet's sample line, which carries `IOT-ANOMALY`.

**Response scripts.** [The `ls -l` screenshot](evidence/job2-active-response-scripts-installed.png) shows both scripts
installed on 7 August: `iotshield_common.py` 1725 bytes, `iotshield-respond.py` 1246 bytes. The reference code is
larger even without blank lines (2497 and 1650 bytes) and without comments (about 2265 and 1323 bytes). So the
deployed scripts were a different text, and their content is not known.

**Wazuh agent.** One screenshot lists `raspi-01` as agent 001, disconnected. The alerts screenshot from 13 August shows
events from `raspi-01` as agent 002, so the agent was registered again and reporting by then.

**Wazuh version.** `wazuh-logtest` reports v4.14.7, from the all-in-one install of the jobsheet. The November audit in
SENTINEL found the rebuilt manager running `wazuh/wazuh-manager:4.14.8` in Docker.

## Weak points in the reference configuration

I found these by reading the code. None of them was tested on a router.

1. **Job 5 attacks do not block on their own.** The `<active-response>` blocks list rules 100250, 100201 and 100300.
   Rules 100260 (port scan), 100271 (MQTT flood) and 100280 (ICMP flood) are not listed. They only count towards rule
   100300, so an attacker is blocked after three offences in an hour, not after the first. To block at once, add the
   three IDs to the tier-2 `<rules_id>`.
2. **Tier 3 can be undone early.** Tier 2 adds the address with a 10-minute timeout. If tier 3 fires within those ten
   minutes, the script adds the same address to the same list again. RouterOS does not allow two entries for one
   address in one list, so this add is likely to fail and leave the 10-minute entry in place. Separately, the
   `delete` that Wazuh sends when the tier-2 response expires removes every entry for the address. That includes a
   one-hour entry, if one exists.
3. **The router's host key is not checked.** The script calls SSH with `StrictHostKeyChecking=no`. A host that takes
   over 10.10.10.1 on the server segment would receive the commands. Pin the router's key in
   `/var/ossec/.ssh/known_hosts` instead.
4. **Lab-only settings.** MQTT accepts anonymous clients without TLS. The SSH key has no passphrase. The whole server
   subnet 10.10.10.0/24 is whitelisted, so an attacker on that segment is never blocked.

## Rule IDs shared with the SENTINEL detection kit

The November detection kit in
[sentinel-wazuh-dashboard](https://github.com/wh1techapel/sentinel-wazuh-dashboard/tree/main/detection) keeps the
scenario IDs from this jobsheet, with different logic:

| Rule | This jobsheet | SENTINEL detection kit |
|---|---|---|
| 100250 | S1, on built-in rules 5712 and 5720 | S1, 8 or more failed logins from one address |
| 100260 | S3, any `PORTSCAN` log line | S3, 15 or more destination ports in 20 s (counter rule 100261) |
| 100270, 100271 | S4, 10 connections in 30 s | the same threshold, plus 100272 (attacker segment) and 100273 (IoT reconnects) |
| 100280 | S6, any `ICMP-FLOOD` log line | S6, 10 logged bursts in 10 s (counter rule 100281) |

The detection kit has no active response. Load only one of the two rule files on a manager.
