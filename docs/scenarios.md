# Scenarios

The jobsheet tests six scenarios. Each entry gives the trigger, the expected result from the jobsheet, and what the
surviving evidence shows. The attack commands are in [attack-simulation](../attack-simulation/README.md).

## S1: SSH brute force (Job 2)

- **Trigger:** Hydra from Kali against `labuser@10.10.20.10`.
- **Detection:** the Pi agent reports the failures. Built-in rules 5712 or 5720 fire, then rule 100250 (level 10).
- **Response:** Kali's address goes into `wazuh_block` for 10 minutes, and `active-responses.log` shows
  `BLOKIR-PENYERANG TIER-2`. The script logs this line even when its SSH call fails, so check the router's address
  list too. SSH from Kali then times out. The Pi also blocks Kali locally with Wazuh's
  `firewall-drop`.
- **Evidence:** the SSH key from the manager to the router works, the firewall rules are in place, and the scripts are
  installed. No screenshot shows the block itself.

## S2: compromised IoT device (Job 3)

- **Trigger:** the ESP32 in anomaly mode connects to 10.10.99.100:4444 every few seconds.
- **Detection:** the router's default-deny rule drops and logs the traffic. Rule 100200 fires per event, then 100201 at
  5 events in 60 s (level 10).
- **Response:** the ESP32 goes into `iot_quarantine` for 10 minutes, both directions, and the log shows
  `ISOLASI-PERANGKAT TIER-2`. The exhibition sketch blinks its red LED after three failed connections, but the
  default-deny rule causes those failures too, so the LED does not prove the isolation.
- **Evidence:** `wazuh-logtest` decodes the sample line as `mikrotik-iot` and fires rule 100200. A photo shows
  `mosquitto_sub` on the mini PC receiving `iot/suhu 27.5`, the message the sketch sends in normal mode. No screenshot
  shows the isolation.

## S5: escalation and whitelist (Job 4)

The jobsheet tests the ladder in five steps:

1. One or two failed SSH logins: an alert, no block (tier 1).
2. A full Hydra run: a 10-minute block (tier 2).
3. Three offences in an hour: a 1-hour block and a notification (tier 3).
4. The ESP32 in anomaly mode: a 10-minute isolation (tier 2).
5. An attack from a whitelisted address (10.10.10.x): `SKIP` in the log, no block.

**Evidence:** none. Weak point 3 in [reference-vs-as-built.md](reference-vs-as-built.md) explains why tier 3 may not
hold for an hour.

## S3, S4, S6: extra attacks (Job 5)

| Scenario | Trigger | Alert |
|---|---|---|
| S3 port scan | `nmap -sS -p 1-1000 10.10.20.10` from Kali | `PORTSCAN` in the router log, rule 100260 |
| S4 MQTT abuse | 30 quick `mosquitto_pub` connections from Kali | 10 or more `New connection` lines in 30 s, rule 100271 |
| S6 ICMP flood | `ping -f 10.10.20.10` from Kali | `ICMP-FLOOD` in the router log, rule 100280 |

The jobsheet expects Kali to be blocked in each case. With the reference `ossec.conf`, these rules do not trigger the
response on the first alert. A scan or flood probably reaches three offences within seconds, which fires tier 3 and
blocks Kali for an hour. See weak point 2 in [reference-vs-as-built.md](reference-vs-as-built.md).

**Evidence:** none in this repository. In November 2026, the SENTINEL detection kit was installed on the rebuilt
manager. The SENTINEL README records S1, S4 and S6 fired on purpose and S3 fired by a real scan. That kit only
detects and does not block.
