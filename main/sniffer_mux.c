#include "sniffer_mux.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "ids_monitor.h"
#include <string.h>

static const char *TAG = "sniffer_mux";

#define MAX_CONSUMERS 8

static sniffer_mux_cb_t s_consumers[MAX_CONSUMERS];
static int s_count = 0;
static SemaphoreHandle_t s_mutex = NULL;
static bool s_promiscuous_on = false;

static void ensure_mutex(void) {
  if (s_mutex == NULL) {
    s_mutex = xSemaphoreCreateMutex();
  }
}

static void demux_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  sniffer_mux_cb_t local[MAX_CONSUMERS];
  int count = 0;

  if (s_mutex == NULL) {
    return;
  }

  if (xSemaphoreTake(s_mutex, 0) != pdTRUE) {
    return;
  }
  count = s_count;
  memcpy(local, s_consumers, sizeof(sniffer_mux_cb_t) * count);
  xSemaphoreGive(s_mutex);

  /* IDS piggybacks on any active sniffer without owning promiscuous mode alone */
  ids_monitor_process_packet(buf, type);

  for (int i = 0; i < count; i++) {
    if (local[i]) {
      local[i](buf, type);
    }
  }
}

static esp_err_t enable_promiscuous(void) {
  wifi_promiscuous_filter_t filter = {
      .filter_mask = WIFI_PROMIS_FILTER_MASK_ALL,
  };
  esp_err_t err = esp_wifi_set_promiscuous_filter(&filter);
  if (err != ESP_OK) {
    return err;
  }
  err = esp_wifi_set_promiscuous_rx_cb(demux_cb);
  if (err != ESP_OK) {
    return err;
  }
  err = esp_wifi_set_promiscuous(true);
  if (err == ESP_OK) {
    s_promiscuous_on = true;
    ESP_LOGI(TAG, "Promiscuous mode enabled");
  }
  return err;
}

static esp_err_t disable_promiscuous(void) {
  esp_err_t err = esp_wifi_set_promiscuous(false);
  esp_wifi_set_promiscuous_rx_cb(NULL);
  s_promiscuous_on = false;
  ESP_LOGI(TAG, "Promiscuous mode disabled");
  return err;
}

esp_err_t sniffer_mux_register(sniffer_mux_cb_t cb) {
  if (cb == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  ensure_mutex();
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
    return ESP_ERR_TIMEOUT;
  }

  for (int i = 0; i < s_count; i++) {
    if (s_consumers[i] == cb) {
      xSemaphoreGive(s_mutex);
      return ESP_OK; /* already registered */
    }
  }

  if (s_count >= MAX_CONSUMERS) {
    xSemaphoreGive(s_mutex);
    return ESP_ERR_NO_MEM;
  }

  s_consumers[s_count++] = cb;
  bool need_enable = !s_promiscuous_on;
  xSemaphoreGive(s_mutex);

  if (need_enable) {
    return enable_promiscuous();
  }
  return ESP_OK;
}

esp_err_t sniffer_mux_unregister(sniffer_mux_cb_t cb) {
  if (cb == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  ensure_mutex();
  if (xSemaphoreTake(s_mutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
    return ESP_ERR_TIMEOUT;
  }

  int found = -1;
  for (int i = 0; i < s_count; i++) {
    if (s_consumers[i] == cb) {
      found = i;
      break;
    }
  }

  if (found < 0) {
    xSemaphoreGive(s_mutex);
    return ESP_OK;
  }

  for (int i = found; i < s_count - 1; i++) {
    s_consumers[i] = s_consumers[i + 1];
  }
  s_count--;
  bool need_disable = (s_count == 0 && s_promiscuous_on);
  xSemaphoreGive(s_mutex);

  if (need_disable) {
    return disable_promiscuous();
  }
  return ESP_OK;
}
