# Verification protocol

A translation of the jobsheet appendix "Protokol Verifikasi Lab", by the MK2 subject teacher. Run each check, compare
the result, and stop at the first failure: fix that component before the next phase.

## Phase 0: infrastructure

| # | Check | Command | Expected |
|---|---|---|---|
| 1 | Internet gateway | (router) `/ping 8.8.8.8 count=4` | replies, 0% loss |
| 2 | DNS | (router) `/ping google.com count=4` | replies, the name resolves |
| 3 | Segment gateways | (router) `/ip address print` | .10.1, .20.1, .30.1, .99.1 |
| 4 | IoT Wi-Fi | (router) `/interface wireless print` | `wlan1` running, SSID `LAB-IOT` (RB951 only) |
| 5 | Manager address | (manager) `ip a` | 10.10.10.5/24 |
| 6 | Pi address | (Pi) `ip a` | 10.10.20.10/24 |
| 7 | Pi architecture | (Pi) `uname -m` | `aarch64` |
| 8 | Time sync | (Pi and manager) `timedatectl` | `System clock synchronized: yes` |
| 9 | Wazuh manager | (manager) `systemctl status wazuh-manager` | `active (running)` |
| 10 | Dashboard | open https://10.10.10.5 | the login page |
| 11 | Wazuh agent | (manager) `/var/ossec/bin/agent_control -l` | `raspi-01` Active |
| 12 | SSH on the Pi | (Kali or manager) `ssh labuser@10.10.20.10` | login works |
| 13 | MQTT broker | `mosquitto_sub -h 10.10.20.10 -t 'iot/#' -v` | the test message appears |
| 14 | Attack path | (Kali) `ping 10.10.20.10` | replies |

## Phase 1: S1, SSH brute force

| # | Check | Command | Expected |
|---|---|---|---|
| 15 | Response SSH key | (manager) `sudo -u wazuh ssh -i .../mikrotik_key wazuh-ar@10.10.10.1 "/system identity print"` | the identity, no password prompt |
| 16 | Firewall rule | (router) `/ip firewall filter print` | a drop rule for `src-address-list=wazuh_block` |
| 17 | Script permissions | (manager) `ls -l /var/ossec/active-response/bin/` | `root:wazuh`, mode 750 |
| 18 | Block | (Kali) run Hydra; (manager) `tail active-responses.log` | `BLOKIR-PENYERANG` and Kali's address in `wazuh_block` |
| 19 | Enforcement | (Kali) `ssh 10.10.20.10` after the block | timeout or refused |
| 20 | Release | wait for the timeout; (router) `/ip firewall address-list print` | the address is gone, the log shows `RELEASE` |

For check 15, the lab added `-o PubkeyAcceptedAlgorithms=+ssh-rsa`, because current OpenSSH clients refuse the RSA
signatures that RouterOS v6 needs. For check 18, also look at the address list: the script logs
`BLOKIR-PENYERANG` even when its SSH call fails.

## Phase 2: S2, agentless IoT

| # | Check | Command | Expected |
|---|---|---|---|
| 21 | Decoder | (manager) `wazuh-logtest` with the sample `IOT-ANOMALY` line | decoder `mikrotik-iot`, `srcip` set |
| 22 | Syslog and detection | trigger an anomaly; check `alerts.json` | rules 100200 and 100201 |
| 23 | Normal MQTT | ESP32 in normal mode; `mosquitto_sub` | `iot/suhu 27.5` |
| 24 | Isolation | ESP32 in anomaly mode; `tail active-responses.log` | `ISOLASI-PERANGKAT`, the ESP32 in `iot_quarantine` |

## Phase 3: S5, escalation and whitelist

| # | Check | Action | Expected |
|---|---|---|---|
| 25 | Tier 1, no overreaction | one or two failed SSH logins | an alert, no block |
| 26 | Tier 2 | a full Hydra run | block or isolation for 10 minutes |
| 27 | Tier 3 | three offences within an hour | 1 hour, plus a notification |
| 28 | Whitelist | attack from an admin address (10.10.10.x) | `SKIP` in the log, no block |

On the RB2011 lab, check 4 does not apply. Check that both access points are up and the clients get the expected
addresses instead.
