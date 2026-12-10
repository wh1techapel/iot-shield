// Source: IoT Shield jobsheet, Lampiran Kode C (esp32_iotshield_pameran.ino). Reference code by the
// MK2 subject teacher, published with permission. Rebuilt from a Markdown conversion of the jobsheet PDF: code unchanged.
// The lab Wi-Fi key is replaced with the placeholder CHANGE_ME_WIFI_PSK.
/*  ============================================================
    IoT Shield - ESP32 versi PAMERAN (indikator LED + buzzer + tombol)
    ------------------------------------------------------------
    Tiga status yang terlihat/terdengar oleh penonton:
      NORMAL      -> LED HIJAU menyala, perangkat kirim data MQTT
      MENYERANG   -> LED MERAH menyala + buzzer bunyi (perangkat "diretas")
      TERISOLASI  -> LED MERAH berkedip + buzzer chirp (dikurung IoT Shield)
    Tekan TOMBOL untuk "meretas" perangkat secara langsung saat demo
    (NORMAL <-> MENYERANG), tanpa perlu flash ulang.
    Butuh library: PubSubClient (Sketch > Include Library > Manage Libraries)
    ---- SKEMA KABEL (SESUAIKAN nomor pin bila perlu) ----
      LED HIJAU : GPIO25 -> resistor 220 ohm -> kaki+ LED, kaki- LED -> GND
      LED MERAH : GPIO26 -> resistor 220 ohm -> kaki+ LED, kaki- LED -> GND
      BUZZER    : GPIO27 -> kaki+ buzzer, kaki- buzzer -> GND (buzzer AKTIF)
      TOMBOL    : GPIO14 -> satu kaki tombol, kaki lain tombol -> GND
                  (memakai pull-up internal, jadi tak perlu resistor tambahan)
    Catatan: jika buzzer PASIF (butuh nada), ganti digitalWrite(PIN_BUZZER,HIGH)
             dengan tone(PIN_BUZZER,2000) dan digitalWrite(...,LOW) dengan noTone(PIN_BUZZER).
    ============================================================ */
#include <WiFi.h>
#include <PubSubClient.h>
// ==== Pengaturan jaringan (sama seperti sketch dasar) ====
const char* SSID = "LAB-IOT";            // nama WiFi dari RB951
const char* PASS = "CHANGE_ME_WIFI_PSK"; // kata sandi WiFi
IPAddress local(10,10,30,10), gw(10,10,30,1), mask(255,255,255,0), dns(8,8,8,8);
IPAddress broker(10,10,20,10);           // broker MQTT (lalu lintas DIIZINKAN)
IPAddress badHost(10,10,99,100);         // "C2" penyerang (lalu lintas TERLARANG)
const uint16_t BAD_PORT = 4444;
// ==== Pin perangkat keras ====
const int PIN_LED_HIJAU = 25;            // indikator NORMAL
const int PIN_LED_MERAH = 26;            // indikator MENYERANG / TERISOLASI
const int PIN_BUZZER    = 27;            // suara saat anomali
const int PIN_TOMBOL    = 14;            // tekan untuk meretas/kembali normal
// ==== Status perangkat ====
enum Status { NORMAL, MENYERANG, TERISOLASI };
Status status = NORMAL;
WiFiClient net;
PubSubClient mqtt(net);
unsigned long tPublish = 0, tBeacon = 0, tDebounce = 0;
int gagalKoneksi = 0;                     // hitung kegagalan keluar (tanda dikarantina)
// ---------- SETUP ----------
void setup() {
  Serial.begin(115200);
  pinMode(PIN_LED_HIJAU, OUTPUT);
  pinMode(PIN_LED_MERAH, OUTPUT);
  pinMode(PIN_BUZZER, OUTPUT);
  pinMode(PIN_TOMBOL, INPUT_PULLUP);      // tombol aktif saat ditekan = LOW
  WiFi.config(local, gw, mask, dns);      // pakai IP statik 10.10.30.10
  WiFi.begin(SSID, PASS);
  Serial.print("Menyambung WiFi");
  while (WiFi.status() != WL_CONNECTED) { delay(400); Serial.print("."); }
  Serial.println(" tersambung.");
  mqtt.setServer(broker, 1883);
}
// ---------- Baca tombol (dengan anti-getar sederhana) ----------
void cekTombol() {
  if (digitalRead(PIN_TOMBOL) == LOW && millis() - tDebounce > 400) {
    tDebounce = millis();
    if (status == NORMAL) {
      status = MENYERANG;
      Serial.println("[SIM] Perangkat 'diretas' -> mode MENYERANG");
    } else {                              // dari MENYERANG/TERISOLASI kembali sehat
      status = NORMAL; gagalKoneksi = 0;
      Serial.println("[SIM] Perangkat kembali NORMAL");
    }
  }
}
// ---------- Perilaku NORMAL: kirim data ke broker ----------
void modeNormal() {
  if (!mqtt.connected()) mqtt.connect("esp32-sensor");
  mqtt.loop();
  if (millis() - tPublish > 5000) {       // kirim tiap 5 detik
    tPublish = millis();
    mqtt.publish("iot/suhu", "27.5");
    Serial.println("[NORMAL] publish iot/suhu 27.5");
  }
}
// ---------- Perilaku MENYERANG: beacon ke host terlarang ----------
void modeSerangan() {
  if (millis() - tBeacon > 1500) {        // coba menghubungi "C2" tiap 1,5 dtk
    tBeacon = millis();
    WiFiClient c;
    bool ok = c.connect(badHost, BAD_PORT);   // akan di-drop firewall -> memicu IOT-ANOMALY
    c.stop();
    // WiFi masih nyambung ke AP tapi koneksi KELUAR selalu gagal -> tanda dikarantina
    if (WiFi.status() == WL_CONNECTED && !ok) gagalKoneksi++;
    else gagalKoneksi = 0;
    if (gagalKoneksi >= 3 && status == MENYERANG) {
      status = TERISOLASI;
      Serial.println("[SHIELD] Perangkat berhasil DIISOLASI oleh IoT Shield!");
    }
    Serial.println(status == TERISOLASI ? "[TERISOLASI] semua lalu lintas diblokir perisai"
                                        : "[MENYERANG] beacon ke C2 (10.10.99.100:4444)...");
  }
}
// ---------- Atur LED & buzzer sesuai status (tanpa delay) ----------
void perbaruiIndikator() {
  unsigned long now = millis();
  if (status == NORMAL) {
    digitalWrite(PIN_LED_HIJAU, HIGH);
    digitalWrite(PIN_LED_MERAH, LOW);
    digitalWrite(PIN_BUZZER, LOW);
    return;
  }
  digitalWrite(PIN_LED_HIJAU, LOW);
  if (status == MENYERANG) {
    digitalWrite(PIN_LED_MERAH, HIGH);                         // merah menyala tetap
    digitalWrite(PIN_BUZZER, (now % 800) < 150 ? HIGH : LOW);  // bip 150ms tiap 800ms
  } else {                                                     // TERISOLASI
    digitalWrite(PIN_LED_MERAH, (now % 600) < 300 ? HIGH : LOW); // merah berkedip
    digitalWrite(PIN_BUZZER, (now % 2000) < 80 ? HIGH : LOW);    // chirp pendek jarang
  }
}
// ---------- LOOP UTAMA ----------
void loop() {
  cekTombol();
  if (status == NORMAL) modeNormal();
  else                  modeSerangan();   // MENYERANG & TERISOLASI sama-sama mencoba beacon
  perbaruiIndikator();
}
