#include "packet_monitor.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "pcap_writer.h"
#include "settings_mgr.h"
#include "sniffer_mux.h"
#include <string.h>

static const char *TAG = "pkt_mon";

static volatile bool s_running = false;
static bool s_save_pcap = false;

/* Packet statistics */
static volatile uint32_t s_mgmt_count = 0;
static volatile uint32_t s_ctrl_count = 0;
static volatile uint32_t s_data_count = 0;
static volatile uint32_t s_misc_count = 0;
static volatile uint32_t s_total_count = 0;
static volatile uint32_t s_total_bytes = 0;

/* Subtype counts for management frames */
static volatile uint32_t s_beacon_count = 0;
static volatile uint32_t s_probe_req_count = 0;
static volatile uint32_t s_probe_resp_count = 0;
static volatile uint32_t s_deauth_count = 0;
static volatile uint32_t s_auth_count = 0;

/* Per-channel stats */
#define MAX_CHANNELS 14
static volatile uint32_t s_channel_count[MAX_CHANNELS] = {0};

static void promiscuous_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (!s_running)
    return;

  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  s_total_count++;
  s_total_bytes += pkt->rx_ctrl.sig_len;

  /* Track channel */
  uint8_t ch = pkt->rx_ctrl.channel;
  if (ch >= 1 && ch <= MAX_CHANNELS) {
    s_channel_count[ch - 1]++;
  }

  switch (type) {
  case WIFI_PKT_MGMT: {
    s_mgmt_count++;
    /* Parse management frame subtype from the frame header */
    if (pkt->rx_ctrl.sig_len >= 2) {
      uint8_t subtype = (pkt->payload[0] >> 4) & 0x0F;
      switch (subtype) {
      case 0x08:
        s_beacon_count++;
        break; /* Beacon */
      case 0x04:
        s_probe_req_count++;
        break; /* Probe Request */
      case 0x05:
        s_probe_resp_count++;
        break; /* Probe Response */
      case 0x0C:
        s_deauth_count++;
        break; /* Deauthentication */
      case 0x0B:
        s_auth_count++;
        break; /* Authentication */
      }
    }
    break;
  }
  case WIFI_PKT_CTRL:
    s_ctrl_count++;
    break;
  case WIFI_PKT_DATA:
    s_data_count++;
    break;
  default:
    s_misc_count++;
    break;
  }

  if (s_save_pcap) {
    pcap_writer_write_packet(pkt->payload, pkt->rx_ctrl.sig_len);
  }
}

esp_err_t packet_monitor_start(bool save_pcap) {
  if (s_running) {
    ESP_LOGW(TAG, "Packet monitor already running");
    return ESP_OK;
  }

  ESP_LOGI(TAG, "Starting packet monitor...");
  packet_monitor_reset_stats();

  s_save_pcap = save_pcap;
  if (s_save_pcap) {
    if (pcap_writer_open() != ESP_OK) {
      s_save_pcap = false;
    }
  }

  esp_err_t err = sniffer_mux_register(promiscuous_rx_cb);
  if (err != ESP_OK) {
    return err;
  }

  s_running = true;
  ESP_LOGI(TAG, "Packet monitor started");
  return ESP_OK;
}

esp_err_t packet_monitor_stop(void) {
  if (!s_running) {
    return ESP_OK;
  }

  ESP_LOGI(TAG, "Stopping packet monitor...");
  s_running = false;
  sniffer_mux_unregister(promiscuous_rx_cb);

  if (s_save_pcap) {
    pcap_writer_close();
  }

  ESP_LOGI(TAG, "Packet monitor stopped");
  return ESP_OK;
}

bool packet_monitor_is_running(void) { return s_running; }

cJSON *packet_monitor_get_stats(void) {
  cJSON *obj = cJSON_CreateObject();

  cJSON_AddBoolToObject(obj, "running", s_running);
  cJSON_AddNumberToObject(obj, "total", s_total_count);
  cJSON_AddNumberToObject(obj, "bytes", s_total_bytes);
  cJSON_AddNumberToObject(obj, "mgmt", s_mgmt_count);
  cJSON_AddNumberToObject(obj, "ctrl", s_ctrl_count);
  cJSON_AddNumberToObject(obj, "data", s_data_count);
  cJSON_AddNumberToObject(obj, "misc", s_misc_count);

  /* Management subtypes */
  cJSON *mgmt_detail = cJSON_CreateObject();
  cJSON_AddNumberToObject(mgmt_detail, "beacons", s_beacon_count);
  cJSON_AddNumberToObject(mgmt_detail, "probeReq", s_probe_req_count);
  cJSON_AddNumberToObject(mgmt_detail, "probeResp", s_probe_resp_count);
  cJSON_AddNumberToObject(mgmt_detail, "deauth", s_deauth_count);
  cJSON_AddNumberToObject(mgmt_detail, "auth", s_auth_count);
  cJSON_AddItemToObject(obj, "mgmtDetail", mgmt_detail);

  /* Per-channel */
  cJSON *channels = cJSON_CreateArray();
  for (int i = 0; i < MAX_CHANNELS; i++) {
    cJSON_AddItemToArray(channels, cJSON_CreateNumber(s_channel_count[i]));
  }
  cJSON_AddItemToObject(obj, "channels", channels);

  return obj;
}

void packet_monitor_reset_stats(void) {
  s_mgmt_count = 0;
  s_ctrl_count = 0;
  s_data_count = 0;
  s_misc_count = 0;
  s_total_count = 0;
  s_total_bytes = 0;
  s_beacon_count = 0;
  s_probe_req_count = 0;
  s_probe_resp_count = 0;
  s_deauth_count = 0;
  s_auth_count = 0;
  memset((void *)s_channel_count, 0, sizeof(s_channel_count));
}
