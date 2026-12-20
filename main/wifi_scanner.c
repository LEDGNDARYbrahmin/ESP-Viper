#include "wifi_scanner.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include <string.h>


static const char *TAG = "wifi_scan";

static const char *auth_mode_str(wifi_auth_mode_t authmode) {
  switch (authmode) {
  case WIFI_AUTH_OPEN:
    return "OPEN";
  case WIFI_AUTH_WEP:
    return "WEP";
  case WIFI_AUTH_WPA_PSK:
    return "WPA";
  case WIFI_AUTH_WPA2_PSK:
    return "WPA2";
  case WIFI_AUTH_WPA_WPA2_PSK:
    return "WPA/WPA2";
  case WIFI_AUTH_WPA3_PSK:
    return "WPA3";
  case WIFI_AUTH_WPA2_WPA3_PSK:
    return "WPA2/WPA3";
  case WIFI_AUTH_WAPI_PSK:
    return "WAPI";
  default:
    return "UNKNOWN";
  }
}

cJSON *wifi_scanner_scan(void) {
  ESP_LOGI(TAG, "Starting WiFi scan...");

  /* We need to temporarily switch to APSTA mode for scanning */
  wifi_mode_t original_mode;
  esp_wifi_get_mode(&original_mode);

  if (original_mode == WIFI_MODE_AP) {
    esp_wifi_set_mode(WIFI_MODE_APSTA);
  }

  wifi_scan_config_t scan_config = {
      .ssid = NULL,
      .bssid = NULL,
      .channel = 0,
      .show_hidden = true,
      .scan_type = WIFI_SCAN_TYPE_ACTIVE,
      .scan_time =
          {
              .active = {.min = 100, .max = 300},
          },
  };

  esp_err_t err = esp_wifi_scan_start(&scan_config, true);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Scan failed: %s", esp_err_to_name(err));
    if (original_mode == WIFI_MODE_AP) {
      esp_wifi_set_mode(original_mode);
    }
    return cJSON_CreateArray();
  }

  uint16_t ap_count = 0;
  esp_wifi_scan_get_ap_num(&ap_count);
  ESP_LOGI(TAG, "Found %d access points", ap_count);

  if (ap_count == 0) {
    if (original_mode == WIFI_MODE_AP) {
      esp_wifi_set_mode(original_mode);
    }
    return cJSON_CreateArray();
  }

  /* Cap at 50 results */
  if (ap_count > 50)
    ap_count = 50;

  wifi_ap_record_t *ap_records = malloc(sizeof(wifi_ap_record_t) * ap_count);
  if (!ap_records) {
    ESP_LOGE(TAG, "Failed to allocate memory for scan results");
    if (original_mode == WIFI_MODE_AP) {
      esp_wifi_set_mode(original_mode);
    }
    return cJSON_CreateArray();
  }

  esp_wifi_scan_get_ap_records(&ap_count, ap_records);

  cJSON *arr = cJSON_CreateArray();

  for (int i = 0; i < ap_count; i++) {
    cJSON *ap = cJSON_CreateObject();

    /* SSID - handle hidden networks */
    if (strlen((char *)ap_records[i].ssid) == 0) {
      cJSON_AddStringToObject(ap, "ssid", "[Hidden]");
    } else {
      cJSON_AddStringToObject(ap, "ssid", (char *)ap_records[i].ssid);
    }

    /* BSSID as string */
    char bssid_str[18];
    snprintf(bssid_str, sizeof(bssid_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             ap_records[i].bssid[0], ap_records[i].bssid[1],
             ap_records[i].bssid[2], ap_records[i].bssid[3],
             ap_records[i].bssid[4], ap_records[i].bssid[5]);
    cJSON_AddStringToObject(ap, "bssid", bssid_str);

    cJSON_AddNumberToObject(ap, "channel", ap_records[i].primary);
    cJSON_AddNumberToObject(ap, "rssi", ap_records[i].rssi);
    cJSON_AddStringToObject(ap, "auth", auth_mode_str(ap_records[i].authmode));

    cJSON_AddItemToArray(arr, ap);
  }

  free(ap_records);

  /* Restore original mode */
  if (original_mode == WIFI_MODE_AP) {
    esp_wifi_set_mode(original_mode);
  }

  ESP_LOGI(TAG, "Scan complete, returning %d results", ap_count);
  return arr;
}
