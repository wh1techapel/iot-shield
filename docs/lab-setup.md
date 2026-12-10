# Lab setup

## Hardware and addressing

| Segment | Router port | Gateway | Host | Address |
|---|---|---|---|---|
| WAN | ether1 | DHCP from the school uplink | | |
| Server | ether2 | 10.10.10.1/24 | Mini PC, Wazuh manager | 10.10.10.5 (static) |
| Trusted | ether3 | 10.10.20.1/24 | Raspberry Pi, Wazuh agent `raspi-01`, SSH, Mosquitto | 10.10.20.10 (static) |
| Attacker | ether4 | 10.10.99.1/24 | Tenda AC6 AP (SSID `LAB-ATTACKER`), Kali | DHCP 10.10.99.100-200 |
| IoT | ether5 | 10.10.30.1/24 | Tenda AC6 AP (SSID `LAB-IOT`), ESP32 | 10.10.30.10 (static) |

The router was a MikroTik RB2011UiAS-RM on RouterOS v6. It has no Wi-Fi, so the two Tenda AC6 run as plain access
points in bridge mode: DHCP and NAT off on the AP, uplink cable into the router port. Every segment is routed by the
MikroTik, so the firewall sees all traffic between segments.

The `/ip address print` screenshot ([evidence](evidence/job1-mikrotik-ip-addresses-redacted.png)) confirms ether2,
ether3 and ether4 with these gateways. The IoT gateway on ether5 had not been added when it was taken.

For comparison, the jobsheet's topology with the RB951, where the ESP32 joins the router's own Wi-Fi:

![Jobsheet topology with the RB951](images/jobsheet-topology-rb951.jpg)

## Base configuration of the router

The jobsheet's [`01_base_config.rsc`](../mikrotik/01_base_config.rsc) is written for an RB951. On the RB2011, skip
its `wlan1` and Wi-Fi security profile lines, and put the IoT gateway on ether5 instead of `wlan1`. My field report
for the PSAJ adapted it like this:

```
/system reset-configuration no-defaults=yes skip-backup=yes
/ip dhcp-client add interface=ether1 disabled=no
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
/ip address add address=10.10.10.1/24 interface=ether2 comment="Server / Wazuh"
/ip address add address=10.10.20.1/24 interface=ether3 comment="Trusted / Raspberry Pi"
/ip address add address=10.10.99.1/24 interface=ether4 comment="Attacker / AP bridge"
/ip address add address=10.10.30.1/24 interface=ether5 comment="IoT / AP bridge"
/ip pool add name=pool99 ranges=10.10.99.100-10.10.99.200
/ip dhcp-server add name=dhcp99 interface=ether4 address-pool=pool99 disabled=no
/ip dhcp-server network add address=10.10.99.0/24 gateway=10.10.99.1 dns-server=8.8.8.8
/system clock set time-zone-name=Asia/Jakarta
```

Only the attacker segment uses DHCP. The router's address comments in the screenshot are the jobsheet's ("Server
VLAN10" and so on), so the exact commands typed in the lab are not known.

Set the router clock from NTP. The escalation counts offences per hour, so the clocks of the router, the manager and
the Pi must agree.

## Order of work

The jobsheet builds the lab in this order. Each step names the file it uses.

1. **Router**: base configuration as above (Job 1.1).
2. **Hosts**: static addresses and time sync on the manager and the Pi (Job 1.2).
3. **Wazuh manager** on the mini PC, all-in-one installer (Job 1.3):
   ```bash
   curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
   sudo bash ./wazuh-install.sh -a
   ```
4. **Wazuh agent** on the Pi, named `raspi-01`, pointing at 10.10.10.5 (Job 1.4).
5. **SSH and Mosquitto** on the Pi (Job 1.5): a `labuser` account as the brute force target, and
   [`raspberry-pi/mosquitto/lab.conf`](../raspberry-pi/mosquitto/lab.conf) in `/etc/mosquitto/conf.d/`.
6. **SSH key from the manager to the router** (Job 2.1). Create an RSA key without a passphrase in
   `/var/ossec/.ssh/mikrotik_key`, owned by `root:wazuh`, mode 640. The router user `wazuh-ar` must exist before you
   import the key, so first run the two `/user` lines at the top of
   [`02_firewall_ar.rsc`](../mikrotik/02_firewall_ar.rsc). Then import the public key for `wazuh-ar`. RouterOS v6
   accepts only RSA keys, which current OpenSSH clients refuse unless told otherwise. Test it as the `wazuh` user, with
   the option the lab added:
   ```bash
   sudo -u wazuh ssh -i /var/ossec/.ssh/mikrotik_key -o PubkeyAcceptedAlgorithms=+ssh-rsa \
     wazuh-ar@10.10.10.1 "/system identity print"
   ```
   The response script does not pass this option. See weak point 1 in
   [reference-vs-as-built.md](reference-vs-as-built.md).
7. **Router firewall and syslog** (Job 2.2): [`mikrotik/02_firewall_ar.rsc`](../mikrotik/02_firewall_ar.rsc). It
   creates the `wazuh-ar` user, allowed to log in only from 10.10.10.5. The drop and log rules must sit above any
   accept rule.
8. **Response scripts and whitelist** (Job 2.3): copy both files from
   [`wazuh/active-response/`](../wazuh/active-response/) to `/var/ossec/active-response/bin/`, owner `root:wazuh`,
   `iotshield-respond.py` mode 750 and `iotshield_common.py` mode 640. Copy
   [`wazuh/lists/iotshield_whitelist.txt`](../wazuh/lists/iotshield_whitelist.txt) to `/var/ossec/etc/lists/`.
9. **Manager configuration** (Job 2.4): add
   [`wazuh/ossec.conf.manager-snippet.xml`](../wazuh/ossec.conf.manager-snippet.xml) inside `<ossec_config>`, then
   restart `wazuh-manager`.
10. **Decoders and rules** (Job 3.1): [`wazuh/decoders/local_decoder.xml`](../wazuh/decoders/local_decoder.xml) and
    [`wazuh/rules/local_rules.xml`](../wazuh/rules/local_rules.xml). Check the decoder with `wazuh-logtest` and the
    sample line from the jobsheet:
    ```
    IOT-ANOMALY forward: in:wlan1 out:ether4, src-mac AA:BB:CC:DD:EE:FF, proto TCP (SYN), 10.10.30.10:54321->10.10.99.100:4444, len 60
    ```
    The expected result is decoder `mikrotik-iot`, `srcip` 10.10.30.10, rule 100200.
11. **ESP32** (Job 3.2): flash
    [`esp32_iotshield_basic.ino`](../firmware/esp32/esp32_iotshield_basic/esp32_iotshield_basic.ino) or the exhibition
    sketch. Both need the PubSubClient library. Set the Wi-Fi key first.
12. **Extra detection** (Job 5.A): [`mikrotik/03_extra_detection.rsc`](../mikrotik/03_extra_detection.rsc) on the
    router, and [`raspberry-pi/wazuh-agent-localfile.xml`](../raspberry-pi/wazuh-agent-localfile.xml) on the Pi so the
    agent reads `/var/log/mosquitto/mosquitto.log`. Mosquitto must log to that file (`log_dest file ...`).

[`verification-protocol.md`](verification-protocol.md) lists the checks for each phase.
