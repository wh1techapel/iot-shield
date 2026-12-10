// ESP32 - klien MQTT + simulasi perilaku terkompromi (butuh library PubSubClient)
// Source: IoT Shield jobsheet, Job 3.2. Reference code by the MK2 subject teacher, published with permission.
// Rebuilt from a Markdown conversion of the jobsheet PDF: statements unchanged; the PDF merged the end of the sketch
// (from the WiFi wait loop on) into one line, so its line breaks and indentation are restored.
// The lab Wi-Fi key is replaced with the placeholder CHANGE_ME_WIFI_PSK.
#include <WiFi.h>
#include <PubSubClient.h>
const char* SSID = "LAB-IOT";
const char* PASS = "CHANGE_ME_WIFI_PSK";
IPAddress local(10,10,30,10), gw(10,10,30,1), mask(255,255,255,0), dns(8,8,8,8);
IPAddress broker(10,10,20,10);      // broker MQTT (DIIZINKAN)
IPAddress badHost(10,10,99,100);    // "C2" penyerang (TERLARANG)
const uint16_t BAD_PORT = 4444;
bool anomalyMode = false;           // true = simulasi terkompromi
WiFiClient net; PubSubClient mqtt(net);
void setup(){
  Serial.begin(115200);
  WiFi.config(local, gw, mask, dns);
  WiFi.begin(SSID, PASS);
  while(WiFi.status()!=WL_CONNECTED){ delay(500); Serial.print("."); }
  mqtt.setServer(broker, 1883);
}
void loop(){
  if(!anomalyMode){
    if(!mqtt.connected()) mqtt.connect("esp32-sensor");
    mqtt.loop();
    mqtt.publish("iot/suhu","27.5");
    delay(5000);
  } else {
    WiFiClient c;
    Serial.println("[SIM] beacon ke C2...");
    c.connect(badHost, BAD_PORT);
    c.stop();
    delay(3000);
  }
}
