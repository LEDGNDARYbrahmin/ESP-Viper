#include "beacon_spam.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "beacon";

static volatile bool s_running = false;
static volatile uint32_t s_beacon_count = 0;
static TaskHandle_t s_beacon_task = NULL;
static bool s_is_rickroll = false;

/* Fun/educational SSID list */
static const char *ssid_list[] = {
    "FBI Surveillance Van #3",
    "Pretty Fly for a WiFi",
    "Drop It Like Its Hotspot",
    "The Promised LAN",
    "Bill Wi the Science Fi",
    "Wu Tang LAN",
    "Abraham Linksys",
    "Benjamin FrankLAN",
    "Martin Router King Jr",
    "John Wilkes Bluetooth",
    "Loading...",
    "Searching...",
    "404 Network Unavailable",
    "Hack the Planet!",
    "Free Virus Download",
    "Definitely Not a Trap",
    "Click Here for WiFi",
    "Get Off My LAN",
    "It Burns When IP",
    "No Free WiFi Here",
    "Silence of the LANs",
    "LAN of the Free",
    "The LAN Before Time",
    "Nacho WiFi",
    "Hide Yo Kids Hide Yo WiFi",
    "Winternet Is Coming",
    "TellMyWiFiLoveHer",
    "99 Problems But WiFi Aint 1",
    "Password Is Password",
    "Virus Distribution Center",
};

#define SSID_COUNT (sizeof(ssid_list) / sizeof(ssid_list[0]))

static const char *rickroll_list[] = {
    "1 Never gonna give you up",  "2 Never gonna let you down",
    "3 Never gonna run around",   "4 and desert you",
    "5 Never gonna make you cry", "6 Never gonna say goodbye",
    "7 Never gonna tell a lie",   "8 and hurt you"};

#define RICKROLL_COUNT (sizeof(rickroll_list) / sizeof(rickroll_list[0]))

/*
 * IEEE 802.11 Beacon frame template
 */
static uint8_t beacon_frame_template[] = {
    /* Frame Control - Beacon */
    0x80, 0x00,
    /* Duration */
    0x00, 0x00,
    /* Destination (broadcast) */
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    /* Source (random MAC - to be filled) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* BSSID (same as source - to be filled) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* Sequence Control */
    0x00, 0x00,
    /* Timestamp (8 bytes) */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* Beacon Interval (100 TU = 102.4ms) */
    0x64, 0x00,
    /* Capability Info (ESS + Privacy) */
    0x31, 0x04,
    /* SSID Parameter Set (Tag: 0x00, Len: to be filled) */
    0x00, 0x00, /* tag + length, SSID follows */
};

#define BEACON_HEADER_LEN sizeof(beacon_frame_template)
#define SSID_TAG_OFFSET (BEACON_HEADER_LEN - 2)

static void random_mac(uint8_t *mac) {
  uint32_t r1 = esp_random();
  uint32_t r2 = esp_random();
  mac[0] = (r1 >> 0) & 0xFE; /* Clear multicast bit */
  mac[1] = (r1 >> 8) & 0xFF;
  mac[2] = (r1 >> 16) & 0xFF;
  mac[3] = (r1 >> 24) & 0xFF;
  mac[4] = (r2 >> 0) & 0xFF;
  mac[5] = (r2 >> 8) & 0xFF;
}

static void beacon_spam_task(void *pvParam) {
  const char **current_list = s_is_rickroll ? rickroll_list : ssid_list;
  int current_count = s_is_rickroll ? RICKROLL_COUNT : SSID_COUNT;

  ESP_LOGI(TAG, "Beacon spam task started with %d SSIDs (Rickroll: %d)",
           current_count, s_is_rickroll);

  uint8_t frame[256];
  int ssid_idx = 0;

  /* Supported rates information element */
  static const uint8_t supported_rates[] = {
      0x01, 0x08, /* Tag: Supported Rates, Len: 8 */
      0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24};

  /* DS Parameter Set (channel) */
  static const uint8_t ds_params[] = {
      0x03, 0x01, /* Tag: DS Parameter Set, Len: 1 */
      0x06        /* Channel 6 */
  };

  while (s_running) {
    const char *ssid = current_list[ssid_idx];
    uint8_t ssid_len = strlen(ssid);
    if (ssid_len > 32)
      ssid_len = 32;

    /* Build frame */
    memcpy(frame, beacon_frame_template, BEACON_HEADER_LEN);

    /* Random MAC for source and BSSID */
    uint8_t mac[6];
    random_mac(mac);
    memcpy(frame + 10, mac, 6); /* Source */
    memcpy(frame + 16, mac, 6); /* BSSID */

    /* SSID tag */
    frame[SSID_TAG_OFFSET] = 0x00; /* SSID tag number */
    frame[SSID_TAG_OFFSET + 1] = ssid_len;
    memcpy(frame + BEACON_HEADER_LEN, ssid, ssid_len);

    int offset = BEACON_HEADER_LEN + ssid_len;

    /* Append supported rates */
    memcpy(frame + offset, supported_rates, sizeof(supported_rates));
    offset += sizeof(supported_rates);

    /* Append DS params */
    memcpy(frame + offset, ds_params, sizeof(ds_params));
    offset += sizeof(ds_params);

    /* Send the beacon */
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_AP, frame, offset, false);
    if (err == ESP_OK) {
      s_beacon_count++;
    }

    ssid_idx = (ssid_idx + 1) % current_count;
    vTaskDelay(pdMS_TO_TICKS(5)); /* Small delay between beacons */
  }

  ESP_LOGI(TAG, "Beacon spam stopped. Sent %lu beacons",
           (unsigned long)s_beacon_count);
  s_beacon_task = NULL;
  vTaskDelete(NULL);
}

esp_err_t beacon_spam_start(bool is_rickroll) {
  if (s_running) {
    ESP_LOGW(TAG, "Beacon spam already running");
    return ESP_OK;
  }

  s_beacon_count = 0;
  s_is_rickroll = is_rickroll;
  s_running = true;

  xTaskCreate(beacon_spam_task, "beacon_spam", 4096, NULL, 5, &s_beacon_task);

  ESP_LOGI(TAG, "Beacon spam started");
  return ESP_OK;
}

esp_err_t beacon_spam_stop(void) {
  if (!s_running)
    return ESP_OK;

  ESP_LOGI(TAG, "Stopping beacon spam...");
  s_running = false;
  vTaskDelay(pdMS_TO_TICKS(100));

  return ESP_OK;
}

bool beacon_spam_is_running(void) { return s_running; }

uint32_t beacon_spam_get_count(void) { return s_beacon_count; }
