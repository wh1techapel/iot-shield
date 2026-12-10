# Reference code and the lab as built

The code in this repository is the jobsheet's reference implementation. The lab ran an adapted version. The mini PC
was rebuilt after the PSAJ, by 8 October 2026 at the latest (the SENTINEL audit of 6 November found a Docker install
whose alert archive starts on 8 October). The scripts that ran on it were lost. This page lists what the surviving
screenshots show about the differences, and the weak points I found when reviewing the reference code.

## Differences visible in the screenshots

**Router.** The jobsheet uses an RB951 with built-in Wi-Fi. The lab used an RB2011UiAS-RM with two Tenda AC6 access
points. See [lab-setup.md](lab-setup.md).

**Firewall.** [The firewall screenshot](evidence/job2-mikrotik-firewall-as-built.png) shows rules 0 to 8. It ends
there, so later rules are not visible. These rules differ from [`02_firewall_ar.rsc`](../mikrotik/02_firewall_ar.rsc):

| Topic | Reference script | Lab router, rules 0 to 8 |
|---|---|---|
| Block attacker | forward chain from `wazuh_block` with `log=yes`, and input chain from `wazuh_block` | forward chain, both from and to `wazuh_block`, no logging; no input-chain rule among these |
| Quarantine | after the IoT allow rules, outgoing with `log=yes` | first, with the block rules (rules 0 to 3), no logging |
| MQTT allowed from | 10.10.30.10 only | the whole 10.10.30.0/24 |
| DNS allowed | UDP | UDP and TCP |
| Default-deny log prefix | `IOT-ANOMALY` | `IOT-DENY` |

The reference decoder matches `IOT-ANOMALY`. With the `IOT-DENY` prefix it would not match live router logs, unless
the decoder was changed too. No screenshot shows the decoder that ran. The `wazuh-logtest` screenshot uses the
jobsheet's sample line, which carries `IOT-ANOMALY`.

**SSH from the manager to the router.** [The SSH test screenshot](evidence/job2-ssh-key-manager-to-mikrotik.png)
shows the lab adding `-o PubkeyAcceptedAlgorithms=+ssh-rsa` (and `StrictHostKeyChecking=no`) to the jobsheet's test
command. The reference `ssh()` helper does not pass `PubkeyAcceptedAlgorithms`. See weak point 1.

**Response scripts.** [The `ls -l` screenshot](evidence/job2-active-response-scripts-installed.png) shows both scripts
installed on 7 August: `iotshield_common.py` 1725 bytes, `iotshield-respond.py` 1246 bytes. The reference code is
larger even without blank lines (2497 and 1650 bytes) and without comments (about 2265 and 1323 bytes). So the
deployed scripts were a different text, and their content is not known.

**Wazuh agent.** One screenshot lists `raspi-01` as agent 001, disconnected. The alerts screenshot from 13 August shows
events from `raspi-01` as agent 002, so the agent was registered again and reporting by then.

**Wazuh version.** `wazuh-logtest` reports v4.14.7, from the all-in-one install of the jobsheet. The November audit in
SENTINEL found the rebuilt manager running `wazuh/wazuh-manager:4.14.8` in Docker.

## Weak points in the reference configuration

I found these by reading the code. None of them was tested on a router, so each is an inference.

1. **The response script may not reach the router.** RouterOS v6 accepts only RSA keys for SSH login. OpenSSH 8.8
   and later turn off `ssh-rsa` signatures by default, and the reference `ssh()` does not turn them back on. On a
   current Ubuntu manager, the script would then fail to log in, which is likely why the lab added
   `PubkeyAcceptedAlgorithms=+ssh-rsa`. Add that option to the `ssh` arguments, or to an SSH client config for the
   `wazuh` user.
2. **Job 5 attacks do not block on the first alert.** The `<active-response>` blocks list rules 100250, 100201 and
   100300. Rules 100260 (port scan), 100271 (MQTT flood) and 100280 (ICMP flood) are not listed, so they only count
   towards rule 100300. Rules 100260 and 100280 have no frequency setting, so every `PORTSCAN` or `ICMP-FLOOD` log line
   is an offence. One scan or flood probably reaches three offences within seconds, which fires rule 100300 and
   blocks the attacker for an hour. That may be how Kali was blocked in Job 5. To block at once, add the three IDs to
   the tier-2 `<rules_id>`.
3. **Tier 3 can be undone early.** Tier 2 adds the address with a 10-minute timeout. If tier 3 fires within those ten
   minutes, the script adds the same address to the same list again. RouterOS does not allow two entries for one
   address in one list, so this add is likely to fail and leave the 10-minute entry in place. Separately, the
   `delete` that Wazuh sends when the tier-2 response expires removes every entry for the address. That includes a
   one-hour entry, if one exists.
4. **The log does not prove a block.** `iotshield-respond.py` ignores the result of the SSH call and always logs
   `BLOKIR-PENYERANG` or `ISOLASI-PERANGKAT` with the tier and timeout. A failed SSH call adds a separate
   `SSH error` line. The jobsheet checks success in `active-responses.log`, so also check the router's address list.
5. **The exhibition sketch does not detect isolation.** It switches to `TERISOLASI` after three failed connections
   to 10.10.99.100:4444. The default-deny rule drops that traffic anyway, so the red LED starts blinking a few seconds
   after the button press, whether or not the device is in `iot_quarantine`.
6. **The router's host key is not checked.** The script calls SSH with `StrictHostKeyChecking=no`. A host that takes
   over 10.10.10.1 on the server segment would receive the commands. Pin the router's key in
   `/var/ossec/.ssh/known_hosts` instead.
7. **Lab-only settings.** MQTT accepts anonymous clients without TLS. The SSH key has no passphrase. The whole server
   subnet 10.10.10.0/24 is whitelisted, so an attacker on that segment is never blocked.

## Rule IDs shared with the SENTINEL detection kit

The November detection kit in
[sentinel-wazuh-dashboard](https://github.com/wh1techapel/sentinel-wazuh-dashboard/tree/main/detection) keeps the
scenario IDs from this jobsheet, with different conditions:

| Rule | This jobsheet | SENTINEL detection kit |
|---|---|---|
| 100250 | S1, on built-in rules 5712 and 5720, level 10 | S1, on built-in rules 5712, 5763 and 5720, level 10, at most once a minute; 100251 at level 12 for the attacker segment |
| 100260 | S3, every `PORTSCAN` log line | S3, 15 or more destination ports in 20 s (counter rule 100261) |
| 100270, 100271 | S4, 10 connections in 30 s | the same threshold, plus 100272 (attacker segment) and 100273 (IoT reconnects) |
| 100280 | S6, every `ICMP-FLOOD` log line | S6, 10 logged bursts in 10 s (counter rule 100281) |

The detection kit has no active response. Load only one of the two rule files on a manager.
