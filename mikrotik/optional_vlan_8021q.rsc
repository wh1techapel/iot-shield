# ==== PENGAYAAN: VLAN 802.1Q SUNGGUHAN di RB951 (RouterOS v6) ====
# Source: IoT Shield jobsheet, Pengayaan (optional 802.1Q VLAN variant of Job 1.1).
# Reference code by the MK2 subject teacher, published with permission.
# Rebuilt from a Markdown conversion of the jobsheet PDF: commands unchanged, wrapped lines rejoined.
# The lab Wi-Fi key is replaced with the placeholder CHANGE_ME_WIFI_PSK.
# ALTERNATIF dari 01_base_config.rsc (routed-port). Pakai SALAH SATU, JANGAN keduanya.
# Ini menerapkan TAG 802.1Q asli memakai bridge vlan-filtering.
#
# PERINGATAN KERAS: mengaktifkan vlan-filtering=yes bisa MEMUTUS koneksi ke router.
# Jalankan baris terakhir HANYA saat tersambung via Winbox (klik MAC address),
# dan siapkan akses reset bila terkunci.
#
# Peta port akses (SESUAIKAN): ether2=Server(VLAN10) | ether3=Pi(VLAN20)
#   | ether4=Kali(VLAN99) | wlan1=IoT(VLAN30) | ether5=bebas/trunk.
# LANGKAH 0: reset config bawaan -> /system reset-configuration no-defaults=yes skip-backup=yes
# --- WAN + internet ---
/ip dhcp-client add interface=ether1 disabled=no
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
# --- WiFi wlan1 sebagai AP IoT ---
/interface wireless security-profiles add name=iot-sec mode=dynamic-keys \
  authentication-types=wpa2-psk unicast-ciphers=aes-ccm group-ciphers=aes-ccm \
  wpa2-pre-shared-key="CHANGE_ME_WIFI_PSK"
/interface wireless set wlan1 mode=ap-bridge band=2ghz-b/g/n \
  channel-width=20/40mhz-Ce frequency=auto ssid="LAB-IOT" \
  security-profile=iot-sec disabled=no
# --- Bridge dengan VLAN filtering (mulai OFF supaya tidak terkunci) ---
/interface bridge add name=bridge1 vlan-filtering=no
# --- Port akses + PVID: frame masuk otomatis diberi tag VLAN ---
/interface bridge port add bridge=bridge1 interface=ether2 pvid=10
/interface bridge port add bridge=bridge1 interface=ether3 pvid=20
/interface bridge port add bridge=bridge1 interface=wlan1  pvid=30
/interface bridge port add bridge=bridge1 interface=ether4 pvid=99
# (opsional) ether5 sebagai TRUNK bertag ke switch manageable:
# /interface bridge port add bridge=bridge1 interface=ether5
# --- Tabel VLAN: untagged ke port akses, tagged ke CPU (bridge1) utk routing ---
/interface bridge vlan add bridge=bridge1 vlan-ids=10 untagged=ether2 tagged=bridge1
/interface bridge vlan add bridge=bridge1 vlan-ids=20 untagged=ether3 tagged=bridge1
/interface bridge vlan add bridge=bridge1 vlan-ids=30 untagged=wlan1  tagged=bridge1
/interface bridge vlan add bridge=bridge1 vlan-ids=99 untagged=ether4 tagged=bridge1
# jika pakai trunk ether5: tambahkan tagged=ether5 pada VLAN yang lewat trunk.
# --- Interface VLAN (L3 gateway) di atas bridge ---
/interface vlan add name=vlan10 vlan-id=10 interface=bridge1
/interface vlan add name=vlan20 vlan-id=20 interface=bridge1
/interface vlan add name=vlan30 vlan-id=30 interface=bridge1
/interface vlan add name=vlan99 vlan-id=99 interface=bridge1
# --- IP gateway per VLAN ---
/ip address add address=10.10.10.1/24 interface=vlan10 comment="Server VLAN10"
/ip address add address=10.10.20.1/24 interface=vlan20 comment="Trusted VLAN20"
/ip address add address=10.10.30.1/24 interface=vlan30 comment="IoT VLAN30"
/ip address add address=10.10.99.1/24 interface=vlan99 comment="Attacker VLAN99"
# --- DHCP (bind ke interface VLAN) ---
/ip pool add name=pool30 ranges=10.10.30.50-10.10.30.200
/ip pool add name=pool99 ranges=10.10.99.100-10.10.99.200
/ip dhcp-server add name=dhcp30 interface=vlan30 address-pool=pool30 disabled=no
/ip dhcp-server add name=dhcp99 interface=vlan99 address-pool=pool99 disabled=no
/ip dhcp-server network add address=10.10.30.0/24 gateway=10.10.30.1 dns-server=8.8.8.8
/ip dhcp-server network add address=10.10.99.0/24 gateway=10.10.99.1 dns-server=8.8.8.8
# --- NTP ---
/system clock set time-zone-name=Asia/Jakarta
/system ntp client set enabled=yes primary-ntp=162.159.200.1 secondary-ntp=216.239.35.0
# --- LANGKAH TERAKHIR (RAWAN TERPUTUS): aktifkan VLAN filtering ---
# Pastikan tersambung via Winbox-MAC sebelum baris ini dijalankan.
/interface bridge set bridge1 vlan-filtering=yes
# Catatan: firewall (02_firewall_ar.rsc) & seluruh konfigurasi Wazuh TETAP SAMA,
# karena berbasis IP/address-list, bukan nama interface.
