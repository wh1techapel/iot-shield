# ==== DETEKSI SERANGAN TAMBAHAN di MikroTik (S3 port scan & S6 ICMP flood) ====
# Source: IoT Shield jobsheet, Job 5.A (port scan and ICMP flood detection).
# Reference code by the MK2 subject teacher, published with permission.
# Rebuilt from a Markdown conversion of the jobsheet PDF: commands unchanged, wrapped lines rejoined.
# Jalankan SETELAH 02_firewall_ar.rsc. Semua tetap dikirim ke Wazuh via syslog yang sudah ada.
# PENTING urutan: taruh rule-rule ini DI ATAS rule accept umum.
# ---- S3: PORT SCAN (Nmap) ----
# psd = Port Scan Detection. Paket yang berpola memindai banyak porta -> ditandai & di-log.
# Format psd = WeightThreshold,DelayThreshold,LowPortWeight,HighPortWeight
/ip firewall filter add chain=forward protocol=tcp psd=21,3s,3,1 \
  action=add-src-to-address-list address-list=port_scanner address-list-timeout=1m \
  log=yes log-prefix="PORTSCAN" comment="S3: deteksi port scan"
# ---- S6: ICMP / PING FLOOD (DoS) ----
# 1) jika IP sudah tercatat sbagai flooder -> buang tanpa log (cegah banjir log)
/ip firewall filter add chain=forward protocol=icmp src-address-list=icmp_flood \
  action=drop comment="S6: ICMP flooder sudah terdaftar"
# 2) ICMP dalam batas wajar (10 paket/dtk, burst 5) -> izinkan
/ip firewall filter add chain=forward protocol=icmp limit=10,5:packet \
  action=accept comment="S6: ICMP wajar"
# 3) ICMP melebihi batas -> catat pelaku ke daftar + log SEKALI (memicu deteksi Wazuh)
/ip firewall filter add chain=forward protocol=icmp \
  action=add-src-to-address-list address-list=icmp_flood address-list-timeout=1m \
  log=yes log-prefix="ICMP-FLOOD" comment="S6: ICMP berlebih -> flood"
