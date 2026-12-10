# ==== KONFIG DASAR MIKROTIK RB951 (RouterOS v6) ====
# Source: IoT Shield jobsheet, Job 1.1 (RB951 base configuration).
# Reference code by the MK2 subject teacher, published with permission.
# Rebuilt from a Markdown conversion of the jobsheet PDF: commands unchanged, wrapped lines rejoined.
# The lab Wi-Fi key is replaced with the placeholder CHANGE_ME_WIFI_PSK.
# RB951 = 5 port Ethernet + WiFi 2.4GHz terintegrasi (wlan1) -> TIDAK perlu AP terpisah.
# Peta antarmuka (SESUAIKAN):
#   ether1=WAN | ether2=Server(Manager) | ether3=Pi | ether4=Kali | wlan1=IoT(ESP32) | ether5=bebas
#
# LANGKAH 0 (WAJIB): hapus konfigurasi bawaan RB951 yang menyatukan semua port ke satu bridge,
# agar tiap segmen benar-benar terpisah. Cara aman untuk pemula:
#   /system reset-configuration no-defaults=yes skip-backup=yes
# router akan restart tanpa config -> sambung ulang via Winbox (klik MAC address), lalu tempel skrip ini.
# --- WAN + internet ---
# minta IP + default route otomatis dari uplink sekolah (router jadi klien DHCP di ether1)
/ip dhcp-client add interface=ether1 disabled=no
# NAT: samarkan IP lokal jadi IP router saat keluar ke internet (semua segmen bisa online)
/ip firewall nat add chain=srcnat out-interface=ether1 action=masquerade
# --- WiFi terintegrasi (wlan1) sebagai Access Point segmen IoT ---
# buat profil keamanan WiFi WPA2 (kunci "CHANGE_ME_WIFI_PSK") supaya sinyal tidak terbuka
/interface wireless security-profiles add name=iot-sec mode=dynamic-keys \
  authentication-types=wpa2-psk unicast-ciphers=aes-ccm group-ciphers=aes-ccm \
  wpa2-pre-shared-key="CHANGE_ME_WIFI_PSK"
# nyalakan wlan1 sebagai AP (ap-bridge), nama SSID "LAB-IOT", pakai profil keamanan tadi
/interface wireless set wlan1 mode=ap-bridge band=2ghz-b/g/n \
  channel-width=20/40mhz-Ce frequency=auto ssid="LAB-IOT" \
  security-profile=iot-sec disabled=no
# --- IP gateway tiap segmen (IP router = pintu keluar tiap jaringan) ---
/ip address add address=10.10.10.1/24 interface=ether2 comment="Server VLAN10"
/ip address add address=10.10.20.1/24 interface=ether3 comment="Trusted VLAN20"
/ip address add address=10.10.99.1/24 interface=ether4 comment="Attacker VLAN99"
/ip address add address=10.10.30.1/24 interface=wlan1  comment="IoT VLAN30 (WiFi)"
# --- DHCP: bagikan IP otomatis ke perangkat di segmen IoT (wlan1) & penyerang (ether4) ---
# pool = rentang IP yang boleh dibagikan
/ip pool add name=pool30 ranges=10.10.30.50-10.10.30.200
/ip pool add name=pool99 ranges=10.10.99.100-10.10.99.200
# server DHCP yang menempel pada tiap antarmuka
/ip dhcp-server add name=dhcp30 interface=wlan1 address-pool=pool30 disabled=no
/ip dhcp-server add name=dhcp99 interface=ether4 address-pool=pool99 disabled=no
# beri tahu klien: siapa gateway & DNS-nya
/ip dhcp-server network add address=10.10.30.0/24 gateway=10.10.30.1 dns-server=8.8.8.8
/ip dhcp-server network add address=10.10.99.0/24 gateway=10.10.99.1 dns-server=8.8.8.8
# --- NTP: samakan jam router dgn internet (WAJIB, RB951 tak punya baterai jam) ---
# atur zona waktu
/system clock set time-zone-name=Asia/Jakarta
# ambil waktu akurat dari server NTP (deteksi eskalasi bergantung pada jam yang benar)
/system ntp client set enabled=yes primary-ntp=162.159.200.1 secondary-ntp=216.239.35.0
