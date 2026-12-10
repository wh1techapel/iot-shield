# IoT Shield

Wazuh detects an attack or a misbehaving IoT device on a segmented lab network, and a MikroTik router blocks the
attacker or isolates the device. Responses escalate with repeat offences, and trusted addresses are never touched.

IoT Shield was the practical (Job 1 to Job 5) of the MK2 subject in class XII TJKT, assessed in the PSAJ in
September 2026. I, Glenvio Regalito Rahardjo, built and tested it with my group in class XII TJKT 2. The jobsheet
and the reference code in this repository were written by the MK2 subject teacher and are published with the
teacher's permission. See [NOTICE.md](NOTICE.md).

## How it works

![Detection and response flow from the jobsheet](docs/images/jobsheet-detection-response-flow.jpg)

| Scenario | Detected by | Rule | Response |
|---|---|---|---|
| S1 SSH brute force | Wazuh agent on the Raspberry Pi (built-in rules 5712, 5720) | 100250 | attacker IP into `wazuh_block` for 10 min |
| S2 IoT anomaly | MikroTik logs traffic outside the ESP32 baseline (`IOT-ANOMALY`) over syslog | 100200, then 100201 at 5 in 60 s | device IP into `iot_quarantine` for 10 min |
| S3 port scan | MikroTik port scan detection (`PORTSCAN`) | 100260 | see the note below |
| S4 MQTT connection flood | Mosquitto log read by the agent on the Pi | 100270, then 100271 at 10 in 30 s | see the note below |
| S6 ICMP flood | MikroTik rate limit (`ICMP-FLOOD`) | 100280 | see the note below |
| S5 escalation | 3 offences from one IP in an hour | 100300 | same list for 1 hour (may not hold, see below), optional Telegram message |

One script, [`iotshield-respond.py`](wazuh/active-response/iotshield-respond.py), handles every response. It skips
whitelisted addresses, chooses isolation for the IoT subnet and blocking for anything else, and picks the duration
from the alert level. It reaches the router over SSH, as a router account that accepts logins only from the manager.

Note: in the reference `ossec.conf`, only rules 100250, 100201 and 100300 trigger the response. Rules 100260, 100271
and 100280 raise alerts and count towards the escalation, so they block through tier 3, not on the first alert. The
one-hour tier 3 block may also end early.
[docs/reference-vs-as-built.md](docs/reference-vs-as-built.md) lists these and the other weak points.

## The lab as built

The jobsheet targets a MikroTik RB951 with built-in Wi-Fi. The lab used a MikroTik RB2011UiAS-RM, which has no Wi-Fi,
so two Tenda AC6 access points in bridge mode served the IoT and attacker segments.

```mermaid
flowchart TB
  wan["School uplink"] --- e1["ether1 WAN"]
  subgraph rb["MikroTik RB2011UiAS-RM: gateway, firewall, enforcement point"]
    e1
    e2["ether2 10.10.10.1/24"]
    e3["ether3 10.10.20.1/24"]
    e4["ether4 10.10.99.1/24"]
    e5["ether5 10.10.30.1/24"]
  end
  e2 --- mgr["Mini PC 10.10.10.5: Wazuh manager"]
  e3 --- pi["Raspberry Pi 10.10.20.10: Wazuh agent, SSH, Mosquitto"]
  e4 --- apa["Tenda AC6 AP, SSID LAB-ATTACKER"] -.- kali["Kali, DHCP 10.10.99.x"]
  e5 --- api["Tenda AC6 AP, SSID LAB-IOT"] -.- esp["ESP32 10.10.30.10"]
```

Ports, addressing and setup: [docs/lab-setup.md](docs/lab-setup.md). Detection and response in detail:
[docs/architecture.md](docs/architecture.md) and [docs/scenarios.md](docs/scenarios.md).

## Status and evidence

- My group reports that all five jobs were completed during the PSAJ in September 2026.
- The surviving screenshots cover the Job 1 setup, the Job 2 configuration, and the Job 3 decoder test and ESP32
  traffic. None of them captures a block, an isolation, the escalation tiers (Job 4) or the Job 5 attacks.
  [docs/evidence/](docs/evidence/README.md) says what each screenshot shows and does not show.
- The lab mini PC was rebuilt later, and the scripts that ran on it are lost. The screenshots show that the deployed
  scripts and firewall were not identical to the reference code. See
  [docs/reference-vs-as-built.md](docs/reference-vs-as-built.md).
- The hardware is no longer set up, so nothing here was re-run on a router. The unit tests check the response logic
  with a fake SSH call, and check that the Wazuh and RouterOS files agree with each other.

## Repository layout

- [`wazuh/`](wazuh/): active-response scripts, decoders, rules, the manager `ossec.conf` snippet, the whitelist.
- [`mikrotik/`](mikrotik/): RouterOS v6 scripts. Base configuration for the RB951, firewall and address lists, the
  extra detection for S3 and S6, and an optional 802.1Q VLAN variant.
- [`raspberry-pi/`](raspberry-pi/): the Mosquitto listener and the agent block that ships the broker log (S4).
- [`firmware/esp32/`](firmware/esp32/): the basic sensor sketch with an anomaly mode, and the exhibition sketch with
  LEDs, a buzzer and a button.
- [`attack-simulation/`](attack-simulation/README.md): the lab attack commands and when you may run them.
- [`tests/`](tests/): unit tests for the response logic.
- [`docs/`](docs/): architecture, lab setup, scenarios, differences from the reference, the verification protocol,
  evidence.

Each code file starts with a comment that names its jobsheet section. The lab Wi-Fi key is replaced with
`CHANGE_ME_WIFI_PSK`.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests need Python 3.8 or later and no extra packages.

## Related: SENTINEL

In November 2026, the detection for S1, S3, S4 and S6 was rebuilt as a detection-only kit for the rebuilt lab
manager, and shown on the SENTINEL dashboard. It lives in the
[sentinel-wazuh-dashboard](https://github.com/wh1techapel/sentinel-wazuh-dashboard/tree/main/detection) repository.
That kit keeps the scenario rule IDs from this jobsheet but changes the thresholds and adds counter rules, so do not
load both rule files on one manager.

## Safety

Run the attack commands only on an isolated lab network that you are allowed to test. The configuration is made for a
classroom lab: MQTT accepts anonymous clients without TLS, the manager's SSH key to the router has no passphrase, and
the whole server subnet is whitelisted.
