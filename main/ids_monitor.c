#include "ids_monitor.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include <stdio.h>
#include <string.h>

#define MAX_MACS 32
#define DEAUTH_THRESHOLD 15
#define BEACON_THRESHOLD 100

static const char *TAG = "ids";

typedef struct {
  uint8_t mac[6];
  uint32_t deauth_count;
  uint32_t beacon_count;
  bool in_use;
} mac_stat_t;

static mac_stat_t s_stats[MAX_MACS];
static SemaphoreHandle_t s_mutex = NULL;
static bool s_alert_active = false;
static char s_alert_desc[128] = {0};
static int s_alert_ttl_sec = 0;

static esp_timer_handle_t s_timer;

static void ids_timer_cb(void *arg) {
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
    if (s_alert_ttl_sec > 0) {
      s_alert_ttl_sec--;
      if (s_alert_ttl_sec == 0) {
        s_alert_active = false;
        s_alert_desc[0] = '\0';
      }
    }

    for (int i = 0; i < MAX_MACS; i++) {
      if (!s_stats[i].in_use)
        continue;

      if (s_stats[i].deauth_count > DEAUTH_THRESHOLD) {
        s_alert_active = true;
        s_alert_ttl_sec = 15;
        snprintf(s_alert_desc, sizeof(s_alert_desc),
                 "Deauth Flood detected from %02X:%02X:%02X:%02X:%02X:%02X",
                 s_stats[i].mac[0], s_stats[i].mac[1], s_stats[i].mac[2],
                 s_stats[i].mac[3], s_stats[i].mac[4], s_stats[i].mac[5]);
        ESP_LOGW(TAG, "IDS ALERT: %s", s_alert_desc);
      } else if (s_stats[i].beacon_count > BEACON_THRESHOLD) {
        s_alert_active = true;
        s_alert_ttl_sec = 15;
        snprintf(s_alert_desc, sizeof(s_alert_desc),
                 "Beacon Flood detected from %02X:%02X:%02X:%02X:%02X:%02X",
                 s_stats[i].mac[0], s_stats[i].mac[1], s_stats[i].mac[2],
                 s_stats[i].mac[3], s_stats[i].mac[4], s_stats[i].mac[5]);
        ESP_LOGW(TAG, "IDS ALERT: %s", s_alert_desc);
      }
      /* Reset counters for next window; keep slots for hot MACs */
      s_stats[i].deauth_count = 0;
      s_stats[i].beacon_count = 0;
    }
    xSemaphoreGive(s_mutex);
  }
}

esp_err_t ids_monitor_init(void) {
  s_mutex = xSemaphoreCreateMutex();
  memset(s_stats, 0, sizeof(s_stats));

  const esp_timer_create_args_t timer_args = {.callback = &ids_timer_cb,
                                              .name = "ids_timer"};
  ESP_ERROR_CHECK(esp_timer_create(&timer_args, &s_timer));
  ESP_ERROR_CHECK(esp_timer_start_periodic(s_timer, 1000000)); // 1 second
  return ESP_OK;
}

static mac_stat_t *get_or_alloc_stat(const uint8_t *mac) {
  mac_stat_t *empty = NULL;
  for (int i = 0; i < MAX_MACS; i++) {
    if (s_stats[i].in_use && memcmp(s_stats[i].mac, mac, 6) == 0) {
      return &s_stats[i];
    }
    if (empty == NULL && !s_stats[i].in_use) {
      empty = &s_stats[i];
    }
  }
  if (empty) {
    memcpy(empty->mac, mac, 6);
    empty->deauth_count = 0;
    empty->beacon_count = 0;
    empty->in_use = true;
  }
  return empty;
}

void ids_monitor_process_packet(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT)
    return;

  if (xSemaphoreTake(s_mutex, 0) == pdTRUE) {
    const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
    if (pkt->rx_ctrl.sig_len >= 24) {
      uint8_t subtype = (pkt->payload[0] >> 4) & 0x0F;
      const uint8_t *src_mac = pkt->payload + 10; // Addr2 (Transmitter)

      if (subtype == 0x0C || subtype == 0x0A) { // Deauth or Disassoc
        mac_stat_t *stat = get_or_alloc_stat(src_mac);
        if (stat)
          stat->deauth_count++;
      } else if (subtype == 0x08) { // Beacon
        mac_stat_t *stat = get_or_alloc_stat(src_mac);
        if (stat)
          stat->beacon_count++;
      }
    }
    xSemaphoreGive(s_mutex);
  }
}

bool ids_monitor_get_alert(char *desc_buf, size_t buf_len) {
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
    bool active = s_alert_active;
    if (active && desc_buf && buf_len > 0) {
      strncpy(desc_buf, s_alert_desc, buf_len - 1);
      desc_buf[buf_len - 1] = '\0';
    }
    /* Keep alert latched until explicitly cleared so UI polling does not miss it */
    xSemaphoreGive(s_mutex);
    return active;
  }
  return false;
}

void ids_monitor_clear_alert(void) {
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
    s_alert_active = false;
    s_alert_ttl_sec = 0;
    s_alert_desc[0] = '\0';
    xSemaphoreGive(s_mutex);
  }
}
