# ==== FIREWALL: address-list block (S1) + baseline IoT (S2) + karantina (S5) ====
# Source: IoT Shield jobsheet, Job 2.2 (firewall, address lists, syslog).
# Reference code by the MK2 subject teacher, published with permission.
# Rebuilt from a Markdown conversion of the jobsheet PDF: commands unchanged, wrapped lines rejoined.
# buat grup hak akses & user khusus utk Wazuh (hanya boleh dari IP Manager 10.10.10.5)
/user group add name=wazuh-api policy=ssh,read,write,test
/user add name=wazuh-ar group=wazuh-api address=10.10.10.5
# S1: apa pun yang masuk daftar "wazuh_block" -> DIBUANG (inilah efek blokir dari Wazuh)
/ip firewall filter add chain=forward src-address-list=wazuh_block action=drop \
  log=yes log-prefix="WAZUH-BLOCK" comment="AR: blokir penyerang (forward)"
/ip firewall filter add chain=input src-address-list=wazuh_block action=drop \
  comment="AR: blokir penyerang (input)"
# S2 baseline (default-deny): ESP32 HANYA boleh ke broker MQTT; selain itu dianggap anomali
# izinkan ESP32 -> broker MQTT port 1883
/ip firewall filter add chain=forward src-address=10.10.30.10 dst-address=10.10.20.10 \
  protocol=tcp dst-port=1883 action=accept comment="IoT allow: MQTT"
# izinkan DNS (agar nama domain bisa diterjemahkan)
/ip firewall filter add chain=forward src-address=10.10.30.0/24 protocol=udp dst-port=53 action=accept comment="IoT allow: DNS"
# izinkan NTP (agar jam perangkat benar)
/ip firewall filter add chain=forward src-address=10.10.30.0/24 protocol=udp dst-port=123 action=accept comment="IoT allow: NTP"
# selain yang diizinkan di atas -> BUANG + catat log "IOT-ANOMALY" (jadi bahan deteksi S2)
/ip firewall filter add chain=forward src-address=10.10.30.0/24 action=drop \
  log=yes log-prefix="IOT-ANOMALY" comment="IoT default-deny + log"
# S5: perangkat yang masuk daftar "iot_quarantine" -> diblokir DUA arah (isolasi total)
/ip firewall filter add chain=forward src-address-list=iot_quarantine action=drop \
  log=yes log-prefix="IOT-QUARANTINE" comment="IoT quarantine keluar"
/ip firewall filter add chain=forward dst-address-list=iot_quarantine action=drop comment="IoT quarantine masuk"
# Kirim log firewall MikroTik ke Wazuh lewat syslog (jadi sumber deteksi S2)
# definisikan tujuan log = Manager 10.10.10.5 port 514
/system logging action add name=wazuh target=remote remote=10.10.10.5 remote-port=514 src-address=10.10.10.1
# kirim semua log bertopik "firewall" ke tujuan tadi
/system logging add topics=firewall action=wazuh
# PENTING: rule drop/log harus DI ATAS rule accept. Cek urutannya: /ip firewall filter print
