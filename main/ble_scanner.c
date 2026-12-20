#include "ble_scanner.h"
#include "esp_bt.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host/ble_gap.h"
#include "host/ble_hs.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include <string.h>

static const char *TAG = "ble_scan";

#define MAX_BLE_DEVICES 64

typedef struct {
  uint8_t addr[6];
  int8_t rssi;
  char name[32];
  uint8_t addr_type;
  uint16_t mfg_id;
} ble_device_t;

static ble_device_t s_devices[MAX_BLE_DEVICES];
static int s_device_count = 0;
static bool s_scan_complete = false;
static bool s_initialized = false;

static bool addr_exists(const uint8_t *addr) {
  for (int i = 0; i < s_device_count; i++) {
    if (memcmp(s_devices[i].addr, addr, 6) == 0) {
      return true;
    }
  }
  return false;
}

static int ble_gap_event_handler(struct ble_gap_event *event, void *arg) {
  if (event->type == BLE_GAP_EVENT_DISC) {
    if (addr_exists(event->disc.addr.val) ||
        s_device_count >= MAX_BLE_DEVICES) {
      return 0;
    }

    ble_device_t *dev = &s_devices[s_device_count];
    memcpy(dev->addr, event->disc.addr.val, 6);
    dev->rssi = event->disc.rssi;
    dev->addr_type = event->disc.addr.type;
    dev->name[0] = '\0';
    dev->mfg_id = 0xFFFF; // Unknown

    /* Try to extract device name from advertisement data */
    struct ble_hs_adv_fields fields;
    if (ble_hs_adv_parse_fields(&fields, event->disc.data,
                                event->disc.length_data) == 0) {
      if (fields.name != NULL && fields.name_len > 0) {
        int len = (fields.name_len < 31) ? fields.name_len : 31;
        memcpy(dev->name, fields.name, len);
        dev->name[len] = '\0';
      }
      if (fields.mfg_data != NULL && fields.mfg_data_len >= 2) {
        dev->mfg_id = fields.mfg_data[0] | (fields.mfg_data[1] << 8);
      }
    }

    s_device_count++;
  } else if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
    ESP_LOGI(TAG, "BLE scan complete, found %d devices", s_device_count);
    s_scan_complete = true;
  }

  return 0;
}

static void ble_host_task(void *param) {
  ESP_LOGI(TAG, "NimBLE host task started");
  nimble_port_run();
  nimble_port_freertos_deinit();
}

static uint8_t s_own_addr_type;

static void ble_on_sync(void) {
  ESP_LOGI(TAG, "BLE host synced");
  int rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
  if (rc != 0) {
    ESP_LOGE(TAG, "Error determining address type; rc=%d", rc);
  }
}

esp_err_t ble_scanner_init(void) {
  if (s_initialized)
    return ESP_OK;

  ESP_LOGI(TAG, "Initializing NimBLE...");

  /* Initialize NimBLE */
  esp_err_t ret = nimble_port_init();
  if (ret != ESP_OK) {
    ESP_LOGE(TAG, "nimble_port_init failed: %s", esp_err_to_name(ret));
    return ret;
  }

  ble_hs_cfg.sync_cb = ble_on_sync;

  nimble_port_freertos_init(ble_host_task);
  s_initialized = true;

  /* Wait for BLE to sync */
  vTaskDelay(pdMS_TO_TICKS(1000));

  ESP_LOGI(TAG, "NimBLE initialized");
  return ESP_OK;
}

cJSON *ble_scanner_scan(void) {
  ESP_LOGI(TAG, "Starting BLE scan...");

  if (!s_initialized) {
    ESP_LOGE(TAG, "BLE not initialized");
    return cJSON_CreateArray();
  }

  /* Reset results */
  s_device_count = 0;
  s_scan_complete = false;

  struct ble_gap_disc_params scan_params = {
      .itvl = BLE_GAP_SCAN_ITVL_MS(100),
      .window = BLE_GAP_SCAN_WIN_MS(100),
      .filter_policy = BLE_HCI_CONN_FILT_NO_WL,
      .limited = 0,
      .passive = 0,
      .filter_duplicates = 1,
  };

  int rc = ble_gap_disc(BLE_OWN_ADDR_PUBLIC, 5000, &scan_params,
                        ble_gap_event_handler, NULL);
  if (rc != 0) {
    ESP_LOGE(TAG, "BLE scan start failed, rc=%d", rc);
    return cJSON_CreateArray();
  }

  /* Wait for scan to complete (5 seconds + buffer) */
  int timeout = 60;
  while (!s_scan_complete && timeout > 0) {
    vTaskDelay(pdMS_TO_TICKS(100));
    timeout--;
  }

  cJSON *arr = cJSON_CreateArray();

  for (int i = 0; i < s_device_count; i++) {
    cJSON *dev = cJSON_CreateObject();

    char addr_str[18];
    snprintf(addr_str, sizeof(addr_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             s_devices[i].addr[5], s_devices[i].addr[4], s_devices[i].addr[3],
             s_devices[i].addr[2], s_devices[i].addr[1], s_devices[i].addr[0]);

    cJSON_AddStringToObject(dev, "addr", addr_str);
    cJSON_AddNumberToObject(dev, "rssi", s_devices[i].rssi);
    cJSON_AddStringToObject(dev, "name",
                            strlen(s_devices[i].name) > 0 ? s_devices[i].name
                                                          : "Unknown");

    const char *type_str = "Unknown";
    static char unk_buf[16];
    switch (s_devices[i].mfg_id) {
    case 0x004C:
      type_str = "Apple";
      break;
    case 0x0006:
      type_str = "Microsoft";
      break;
    case 0x0075:
      type_str = "Samsung";
      break;
    case 0x0118:
      type_str = "Garmin";
      break;
    case 0x00E0:
      type_str = "Google";
      break;
    case 0x008F:
      type_str = "Oura";
      break;
    case 0x0157:
      type_str = "Huami";
      break;
    case 0xFFFF:
      if (s_devices[i].addr_type == BLE_ADDR_PUBLIC)
        type_str = "Public";
      else if (s_devices[i].addr_type == BLE_ADDR_RANDOM)
        type_str = "Random";
      else
        type_str = "Other";
      break;
    default:
      snprintf(unk_buf, sizeof(unk_buf), "Mfg: 0x%04X", s_devices[i].mfg_id);
      type_str = unk_buf;
      break;
    }
    cJSON_AddStringToObject(dev, "type", type_str);

    cJSON_AddItemToArray(arr, dev);
  }

  ESP_LOGI(TAG, "BLE scan returning %d devices", s_device_count);
  return arr;
}
