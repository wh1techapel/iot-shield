# Evidence

Screenshots and photos from my group's lab work in August 2026, taken from our evidence document. They are the only
records left. Lab addresses are private (10.10.x.x). The school uplink address is blacked out in one image.

| File | Job | Shows | Does not show |
|---|---|---|---|
| [job1-mikrotik-internet-ping.png](job1-mikrotik-internet-ping.png) | 1 | the router reaches 8.8.8.8 and resolves google.com | |
| [job1-mikrotik-ip-addresses-redacted.png](job1-mikrotik-ip-addresses-redacted.png) | 1 | gateways on ether2, ether3, ether4 | the IoT gateway on ether5, not added yet |
| [job1-wazuh-manager-running.png](job1-wazuh-manager-running.png) | 1 | `wazuh-manager` active since 7 August | |
| [job1-wazuh-dashboard-login.png](job1-wazuh-dashboard-login.png) | 1 | the dashboard at https://10.10.10.5 | |
| [job1-agent-list-raspi-disconnected.png](job1-agent-list-raspi-disconnected.png) | 1 | agent `raspi-01` registered as 001 | an active agent: it is listed as disconnected |
| [job1-alerts-from-raspi-01.png](job1-alerts-from-raspi-01.png) | 1 | `alerts.json` on 13 August with events from agent 002 `raspi-01` | IoT Shield alerts |
| [job1-mqtt-publish.png](job1-mqtt-publish.png), [job1-mqtt-subscribe.png](job1-mqtt-subscribe.png) | 1 | a test message through the broker on the Pi | |
| [job2-ssh-key-manager-to-mikrotik.png](job2-ssh-key-manager-to-mikrotik.png) | 2 | the `wazuh` user reaches the router with the key, no password, using `PubkeyAcceptedAlgorithms=+ssh-rsa` | |
| [job2-mikrotik-firewall-as-built.png](job2-mikrotik-firewall-as-built.png) | 2 | the block, quarantine and IoT baseline rules as configured | the syslog action |
| [job2-active-response-scripts-installed.png](job2-active-response-scripts-installed.png) | 2 | both scripts installed on 7 August, owner `root:wazuh` | that they match the reference code: the sizes differ |
| [job3-logtest-iot-anomaly.png](job3-logtest-iot-anomaly.png) | 3 | the sample line decoded as `mikrotik-iot`, rule 100200 fires | live router traffic |
| [job3-esp32-mqtt-publishing.png](job3-esp32-mqtt-publishing.png) | 3 | `mosquitto_sub` on the mini PC receiving `iot/suhu 27.5`, the message the sketch sends in normal mode | the ESP32 itself, anomaly mode, isolation |

No image shows a block, an isolation, the escalation tiers (Job 4) or the Job 5 attacks. My group reports that these
were completed during the PSAJ.
