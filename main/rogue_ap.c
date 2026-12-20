#include "rogue_ap.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>

static const char *TAG = "rogue_ap";

static volatile bool s_running = false;
static TaskHandle_t s_task = NULL;

/* ─── Detection Results ─────────────────────────────────────────────── */
#define MAX_RESULTS 30

typedef enum {
  THREAT_NONE = 0,
  THREAT_LOW = 1,
  THREAT_MEDIUM = 2,
  THREAT_HIGH = 3,
  THREAT_CRITICAL = 4,
} threat_level_t;

typedef struct {
  char ssid[33];
  uint8_t bssid[6];
  int8_t rssi;
  uint8_t channel;
  uint8_t authmode;
  threat_level_t threat;
  char description[80];
} rogue_result_t;

static rogue_result_t s_results[MAX_RESULTS];
static int s_result_count = 0;

/* ─── Known suspicious OUI prefixes (cheap hacking chipsets) ────────── */
static const uint8_t suspicious_ouis[][3] = {
    {0x24, 0x0A, 0xC4}, /* Espressif */
    {0x30, 0xAE, 0xA4}, /* Espressif */
    {0xA4, 0xCF, 0x12}, /* Espressif */
    {0xEC, 0xFA, 0xBC}, /* Espressif */
    {0x10, 0x52, 0x1C}, /* Espressif */
    {0xD8, 0xA0, 0x1D}, /* Espressif */
    {0x48, 0x3F, 0xDA}, /* Espressif */
};

static bool is_suspicious_oui(const uint8_t *mac) {
  for (int i = 0;
       i < (int)(sizeof(suspicious_ouis) / sizeof(suspicious_ouis[0])); i++) {
    if (memcmp(mac, suspicious_ouis[i], 3) == 0) {
      return true;
    }
  }
  return false;
}

static void add_result(const char *ssid, const uint8_t *bssid, int8_t rssi,
                       uint8_t channel, uint8_t authmode, threat_level_t threat,
                       const char *desc) {
  if (s_result_count >= MAX_RESULTS)
    return;

  rogue_result_t *r = &s_results[s_result_count];
  strncpy(r->ssid, ssid, sizeof(r->ssid) - 1);
  r->ssid[sizeof(r->ssid) - 1] = '\0';
  memcpy(r->bssid, bssid, 6);
  r->rssi = rssi;
  r->channel = channel;
  r->authmode = authmode;
  r->threat = threat;
  strncpy(r->description, desc, sizeof(r->description) - 1);
  r->description[sizeof(r->description) - 1] = '\0';
  s_result_count++;
}

static void analyze_scan_results(wifi_ap_record_t *records, uint16_t count) {
  s_result_count = 0;

  for (int i = 0; i < count && s_result_count < MAX_RESULTS; i++) {
    /* Check 1: Duplicate SSID on different BSSID */
    for (int j = i + 1; j < count; j++) {
      if (strcmp((char *)records[i].ssid, (char *)records[j].ssid) == 0 &&
          memcmp(records[i].bssid, records[j].bssid, 6) != 0) {

        /* Same SSID, different BSSID — possible evil twin */
        threat_level_t level = THREAT_MEDIUM;
        const char *desc = "Duplicate SSID on different BSSID";

        /* If one is open and other is encrypted → high threat */
        if ((records[i].authmode == WIFI_AUTH_OPEN) !=
            (records[j].authmode == WIFI_AUTH_OPEN)) {
          level = THREAT_HIGH;
          desc = "Evil Twin: Open clone of encrypted network";
        }

        /* If RSSI difference is huge → multiple physical APs */
        int rssi_diff = abs(records[i].rssi - records[j].rssi);
        if (rssi_diff > 30) {
          level = THREAT_HIGH;
          desc = "Duplicate SSID with large signal variance";
        }

        add_result((char *)records[i].ssid, records[i].bssid, records[i].rssi,
                   records[i].primary, records[i].authmode, level, desc);
        add_result((char *)records[j].ssid, records[j].bssid, records[j].rssi,
                   records[j].primary, records[j].authmode, level, desc);
        break; /* Don't double-count */
      }
    }

    /* Check 2: Suspicious OUI (ESP32-based rogue APs) */
    if (is_suspicious_oui(records[i].bssid)) {
      /* Only flag if it's an open network (more suspicious) */
      if (records[i].authmode == WIFI_AUTH_OPEN &&
          strlen((char *)records[i].ssid) > 0) {
        bool already_added = false;
        for (int k = 0; k < s_result_count; k++) {
          if (memcmp(s_results[k].bssid, records[i].bssid, 6) == 0) {
            already_added = true;
            break;
          }
        }
        if (!already_added) {
          add_result((char *)records[i].ssid, records[i].bssid,
                     records[i].rssi, records[i].primary, records[i].authmode,
                     THREAT_LOW, "Open AP with hacking chipset OUI (ESP32)");
        }
      }
    }

    /* Check 3: Hidden SSID — potentially malicious */
    if (strlen((char *)records[i].ssid) == 0) {
      add_result("[Hidden]", records[i].bssid, records[i].rssi,
                 records[i].primary, records[i].authmode, THREAT_LOW,
                 "Hidden SSID network detected");
    }
  }

  ESP_LOGI(TAG, "Analysis complete: %d threats found", s_result_count);
}

static void rogue_scan_task(void *pvParam) {
  ESP_LOGI(TAG, "Rogue AP detection started");

  while (s_running) {
    /* Switch to APSTA for scanning */
    wifi_mode_t original_mode;
    esp_wifi_get_mode(&original_mode);
    if (original_mode == WIFI_MODE_AP) {
      esp_wifi_set_mode(WIFI_MODE_APSTA);
    }

    wifi_scan_config_t scan_cfg = {
        .ssid = NULL,
        .bssid = NULL,
        .channel = 0,
        .show_hidden = true,
        .scan_type = WIFI_SCAN_TYPE_ACTIVE,
        .scan_time = {.active = {.min = 120, .max = 300}},
    };

    esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "Scan failed: %s", esp_err_to_name(err));
      vTaskDelay(pdMS_TO_TICKS(5000));
      continue;
    }

    uint16_t ap_count = 0;
    esp_wifi_scan_get_ap_num(&ap_count);

    if (ap_count > 0) {
      if (ap_count > 50)
        ap_count = 50;

      wifi_ap_record_t *records =
          malloc(sizeof(wifi_ap_record_t) * ap_count);
      if (records) {
        esp_wifi_scan_get_ap_records(&ap_count, records);
        analyze_scan_results(records, ap_count);
        free(records);
      }
    }

    /* Restore mode */
    if (original_mode == WIFI_MODE_AP) {
      esp_wifi_set_mode(original_mode);
    }

    /* Scan every 10 seconds */
    for (int i = 0; i < 100 && s_running; i++) {
      vTaskDelay(pdMS_TO_TICKS(100));
    }
  }

  ESP_LOGI(TAG, "Rogue AP detection stopped");
  s_task = NULL;
  vTaskDelete(NULL);
}

esp_err_t rogue_ap_scan_start(void) {
  if (s_running) {
    ESP_LOGW(TAG, "Already running");
    return ESP_OK;
  }

  s_result_count = 0;
  s_running = true;
  xTaskCreate(rogue_scan_task, "rogue_ap", 4096, NULL, 4, &s_task);

  return ESP_OK;
}

esp_err_t rogue_ap_scan_stop(void) {
  if (!s_running)
    return ESP_OK;

  s_running = false;
  vTaskDelay(pdMS_TO_TICKS(500));
  return ESP_OK;
}

bool rogue_ap_is_running(void) { return s_running; }

cJSON *rogue_ap_get_results(void) {
  cJSON *obj = cJSON_CreateObject();
  cJSON_AddBoolToObject(obj, "running", s_running);
  cJSON_AddNumberToObject(obj, "count", s_result_count);

  cJSON *arr = cJSON_CreateArray();
  for (int i = 0; i < s_result_count; i++) {
    cJSON *item = cJSON_CreateObject();
    cJSON_AddStringToObject(item, "ssid", s_results[i].ssid);

    char bssid_str[18];
    snprintf(bssid_str, sizeof(bssid_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             s_results[i].bssid[0], s_results[i].bssid[1],
             s_results[i].bssid[2], s_results[i].bssid[3],
             s_results[i].bssid[4], s_results[i].bssid[5]);
    cJSON_AddStringToObject(item, "bssid", bssid_str);

    cJSON_AddNumberToObject(item, "rssi", s_results[i].rssi);
    cJSON_AddNumberToObject(item, "channel", s_results[i].channel);
    cJSON_AddNumberToObject(item, "threat", s_results[i].threat);
    cJSON_AddStringToObject(item, "description", s_results[i].description);

    cJSON_AddItemToArray(arr, item);
  }
  cJSON_AddItemToObject(obj, "threats", arr);

  return obj;
}
