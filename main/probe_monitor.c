#include "probe_monitor.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "sniffer_mux.h"
#include <string.h>

static const char *TAG = "probe_mon";

#define MAX_PROBES 64

typedef struct {
  uint8_t mac[6];
  char ssid[33];
  int8_t rssi;
  int64_t timestamp;
} probe_entry_t;

static probe_entry_t s_probes[MAX_PROBES];
static int s_probe_count = 0;
static bool s_running = false;
static SemaphoreHandle_t s_mutex = NULL;

/* Custom 802.11 MAC header matching the SDK structures */
typedef struct {
  uint16_t frame_ctrl;
  uint16_t duration;
  uint8_t addr1[6];
  uint8_t addr2[6];
  uint8_t addr3[6];
  uint16_t seq_ctrl;
} sniffer_mac_header_t;

static void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (!s_running || type != WIFI_PKT_MGMT)
    return;

  wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  sniffer_mac_header_t *mac_hdr = (sniffer_mac_header_t *)pkt->payload;

  /* Check FC for Probe Request (Type 0, Subtype 4) */
  uint8_t fc_type = (mac_hdr->frame_ctrl >> 2) & 0x03;
  uint8_t fc_subtype = (mac_hdr->frame_ctrl >> 4) & 0x0F;

  if (fc_type == 0 && fc_subtype == 4) {
    /* MAC header is 24 bytes. Then comes the payload (Tagged parameters) */
    uint8_t *payload = pkt->payload + 24;
    size_t payload_len = pkt->rx_ctrl.sig_len - 24;

    /* Parse SSID from tagged parameters. ID 0 is SSID */
    char ssid[33] = {0};
    bool has_ssid = false;

    size_t offset = 0;
    while (offset < payload_len - 1) {
      uint8_t tag_id = payload[offset];
      uint8_t tag_len = payload[offset + 1];

      if (offset + 2 + tag_len > payload_len)
        break;

      if (tag_id == 0) { /* SSID Tag ID */
        if (tag_len > 0 && tag_len <= 32) {
          memcpy(ssid, &payload[offset + 2], tag_len);
          ssid[tag_len] = '\0';
          has_ssid = true;
        }
        break;
      }
      offset += 2 + tag_len;
    }

    if (has_ssid && strlen(ssid) > 0) {
      /* Extract sender MAC (addr2) */
      uint8_t *bssid = mac_hdr->addr2;

      xSemaphoreTake(s_mutex, portMAX_DELAY);

      /* Check if we already have this exact MAC + SSID combo recently to
       * prevent spam */
      bool found = false;
      for (int i = 0; i < s_probe_count; i++) {
        if (memcmp(s_probes[i].mac, bssid, 6) == 0 &&
            strcmp(s_probes[i].ssid, ssid) == 0) {
          /* Update timestamp and RSSI */
          s_probes[i].rssi = pkt->rx_ctrl.rssi;
          s_probes[i].timestamp = esp_timer_get_time();
          found = true;
          break;
        }
      }

      if (!found) {
        if (s_probe_count < MAX_PROBES) {
          memcpy(s_probes[s_probe_count].mac, bssid, 6);
          strncpy(s_probes[s_probe_count].ssid, ssid, 32);
          s_probes[s_probe_count].rssi = pkt->rx_ctrl.rssi;
          s_probes[s_probe_count].timestamp = esp_timer_get_time();
          s_probe_count++;
        } else {
          /* Ring buffer replace oldest */
          int oldest_idx = 0;
          for (int i = 1; i < MAX_PROBES; i++) {
            if (s_probes[i].timestamp < s_probes[oldest_idx].timestamp) {
              oldest_idx = i;
            }
          }
          memcpy(s_probes[oldest_idx].mac, bssid, 6);
          strncpy(s_probes[oldest_idx].ssid, ssid, 32);
          s_probes[oldest_idx].rssi = pkt->rx_ctrl.rssi;
          s_probes[oldest_idx].timestamp = esp_timer_get_time();
        }
      }

      xSemaphoreGive(s_mutex);
    }
  }
}

esp_err_t probe_monitor_start(void) {
  if (s_running)
    return ESP_OK;

  if (s_mutex == NULL) {
    s_mutex = xSemaphoreCreateMutex();
  }

  esp_err_t err = sniffer_mux_register(sniffer_cb);
  if (err != ESP_OK) {
    return err;
  }

  s_running = true;
  ESP_LOGI(TAG, "Probe monitor started");
  return ESP_OK;
}

esp_err_t probe_monitor_stop(void) {
  if (!s_running)
    return ESP_OK;

  sniffer_mux_unregister(sniffer_cb);
  s_running = false;
  ESP_LOGI(TAG, "Probe monitor stopped");
  return ESP_OK;
}

bool probe_monitor_is_running(void) { return s_running; }

void probe_monitor_clear(void) {
  if (s_mutex) {
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_probe_count = 0;
    xSemaphoreGive(s_mutex);
  }
}

cJSON *probe_monitor_get_results(void) {
  cJSON *arr = cJSON_CreateArray();
  if (s_mutex) {
    xSemaphoreTake(s_mutex, portMAX_DELAY);

    int64_t now = esp_timer_get_time();

    for (int i = 0; i < s_probe_count; i++) {
      cJSON *obj = cJSON_CreateObject();

      char mac_str[18];
      snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
               s_probes[i].mac[0], s_probes[i].mac[1], s_probes[i].mac[2],
               s_probes[i].mac[3], s_probes[i].mac[4], s_probes[i].mac[5]);

      cJSON_AddStringToObject(obj, "mac", mac_str);
      cJSON_AddStringToObject(obj, "ssid", s_probes[i].ssid);
      cJSON_AddNumberToObject(obj, "rssi", s_probes[i].rssi);
      cJSON_AddNumberToObject(obj, "age_s",
                              (now - s_probes[i].timestamp) / 1000000);

      cJSON_AddItemToArray(arr, obj);
    }

    xSemaphoreGive(s_mutex);
  }
  return arr;
}
