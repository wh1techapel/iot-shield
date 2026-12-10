# Architecture

## Components

- **MikroTik router**: gateway between the four segments, the firewall, and the enforcement point. It drops traffic
  from addresses in two address lists, `wazuh_block` (attackers) and `iot_quarantine` (isolated devices). It also logs
  firewall events to the manager over syslog (UDP 514).
- **Wazuh manager** on the mini PC: receives the agent events and the router syslog, decodes them, matches the rules,
  and runs the active response.
- **Raspberry Pi**: the protected host. Its Wazuh agent reports SSH authentication failures and, for S4, the Mosquitto
  log. It also runs the MQTT broker that the ESP32 publishes to.
- **ESP32**: the IoT device, with no agent. The router watches its traffic. A flag in the sketch, or a button on the
  exhibition version, switches it to an "anomaly" mode that keeps connecting to a forbidden host.
- **Kali**: the attacker, on its own segment.

## Two detection paths, one response

![Detection and response flow from the jobsheet](images/jobsheet-detection-response-flow.jpg)

```mermaid
sequenceDiagram
  participant K as Kali or ESP32
  participant R as MikroTik
  participant P as Pi agent
  participant M as Wazuh manager
  participant S as iotshield-respond.py
  alt S1, agent path
    K->>P: SSH password guesses
    P->>M: authentication failures
    M->>M: 5712 or 5720, then 100250 (level 10)
  else S2, agentless path
    K->>R: traffic outside the ESP32 baseline
    R->>M: syslog "IOT-ANOMALY ..." (default-deny rule)
    M->>M: 100200 per event, 100201 at 5 in 60 s (level 10)
  end
  M->>S: active response "add" with the alert as JSON on stdin
  S->>R: SSH: /ip firewall address-list add list=... address=srcip timeout=...
  Note over M,S: after the active-response timeout, Wazuh sends "delete"
  M->>S: active response "delete"
  S->>R: SSH: remove the address from the list
```

## The response script

[`iotshield-respond.py`](../wazuh/active-response/iotshield-respond.py) reads one alert from standard input and
decides in this order:

1. No `srcip` in the alert: log it and stop.
2. The address is in the whitelist (an address or a subnet per line): log `SKIP` and stop. The whitelist is checked
   first at every tier.
3. The address is in the IoT subnet 10.10.30.0/24: isolate the device (`iot_quarantine`, `ISOLASI-PERANGKAT`).
   Any other address: block the attacker (`wazuh_block`, `BLOKIR-PENYERANG`).
4. Alert level 12 or higher: tier 3, one hour, and a Telegram message if a bot token is set. Below 12: tier 2,
   ten minutes.
5. `add` puts the address in the list with that timeout. `delete` removes every entry for the address from the list
   and logs `RELEASE`.

The shared helpers are in [`iotshield_common.py`](../wazuh/active-response/iotshield_common.py). Every action is
written to `/var/ossec/logs/active-responses.log` with the prefix `iotshield:`.

## Escalation (S5)

![Escalation ladder from the jobsheet](images/jobsheet-escalation-ladder.jpg)

| Tier | Trigger | Action | Duration |
|---|---|---|---|
| 1 | one suspicious event (100200, 100270, or one or two failed SSH logins) | alert only | none |
| 2 | a confirmed pattern (100250, 100201) | block or isolate | 10 minutes |
| 3 | 3 offences from one address in an hour (100300, level 12) | the same, plus a notification | 1 hour, which may end early |

Rule 100300 counts alerts in the group `iotshield_offense`. Rules 100201, 100250, 100260, 100271 and 100280 are in
that group. Weak point 3 in [reference-vs-as-built.md](reference-vs-as-built.md) explains why the one-hour entry may
fail or be removed early.

## Trust and access

- The manager logs in to the router as `wazuh-ar`. That user's group allows `ssh,read,write,test`, and the account
  accepts logins only from 10.10.10.5.
- The private key stays on the manager in `/var/ossec/.ssh/`, readable by the `wazuh` group.
- The manager accepts syslog only from the router, 10.10.10.1 (`<allowed-ips>` in the manager snippet).

[`reference-vs-as-built.md`](reference-vs-as-built.md) lists the weak points of this design.
