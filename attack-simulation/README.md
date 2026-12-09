# Attack simulation

The commands the jobsheet uses to trigger each scenario.

**Run them only on an isolated lab network that you own or are allowed to test.** Do not point them at the school
network, the internet, or any host outside the lab segments. Flood and brute force traffic can disrupt shared
networks.

Kali sits on the attacker segment (10.10.99.0/24). The target is the Raspberry Pi, 10.10.20.10.

## S1: SSH brute force

```bash
# a short list of wrong passwords, so that failures pile up
printf 'admin\n123456\npassword\nroot\ntoor\nletmein\n' > /tmp/pass.txt
hydra -l labuser -P /tmp/pass.txt ssh://10.10.20.10 -t 4
```

Expected: `BLOKIR-PENYERANG` in `/var/ossec/logs/active-responses.log` within seconds, and Kali's address in
`wazuh_block`.

## S2: compromised IoT device

No command. Set `anomalyMode = true` in the basic sketch and flash it, or press the button on the exhibition sketch.
The ESP32 then keeps connecting to 10.10.99.100:4444.

Expected: rules 100200 and 100201, `ISOLASI-PERANGKAT` in the log, the ESP32 in `iot_quarantine`.

## S3: port scan

```bash
sudo nmap -sS -p 1-1000 10.10.20.10
```

## S4: MQTT connection flood

```bash
# each publish opens a new connection
for i in $(seq 1 30); do mosquitto_pub -h 10.10.20.10 -t iot/spam -m x; done
```

## S6: ICMP flood

```bash
sudo ping -f 10.10.20.10
```

For S3, S4 and S6, the expected alerts are rules 100260, 100271 and 100280. The reference configuration does not block
on these rules alone. See [../docs/reference-vs-as-built.md](../docs/reference-vs-as-built.md).
