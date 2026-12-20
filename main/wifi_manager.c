#include "wifi_manager.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "settings_mgr.h"
#include <string.h>

static const char *TAG = "wifi_mgr";
static int s_connected_stations = 0;
static bool s_initialized = false;
#define MAX_TRACKED_CLIENTS 16
static wifi_client_info_t s_clients[MAX_TRACKED_CLIENTS];
static int s_client_count = 0;

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data) {
  if (event_id == WIFI_EVENT_AP_STACONNECTED) {
    wifi_event_ap_staconnected_t *event =
        (wifi_event_ap_staconnected_t *)event_data;
    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), MACSTR, MAC2STR(event->mac));
    ESP_LOGI(TAG, "Station %s joined, AID=%d", mac_str, event->aid);
    s_connected_stations++;

    if (s_client_count < MAX_TRACKED_CLIENTS) {
      memcpy(s_clients[s_client_count].mac, event->mac, 6);
      s_clients[s_client_count].ip = 0; // DHCP not tracked yet
      s_client_count++;
    }
  } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED) {
    wifi_event_ap_stadisconnected_t *event =
        (wifi_event_ap_stadisconnected_t *)event_data;
    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), MACSTR, MAC2STR(event->mac));
    ESP_LOGI(TAG, "Station %s left, AID=%d", mac_str, event->aid);
    if (s_connected_stations > 0)
      s_connected_stations--;

    /* Remove from tracked list */
    for (int i = 0; i < s_client_count; i++) {
      if (memcmp(s_clients[i].mac, event->mac, 6) == 0) {
        if (i < s_client_count - 1) {
          s_clients[i] = s_clients[s_client_count - 1]; /* Swap with last */
        }
        s_client_count--;
        break;
      }
    }
  }
}

esp_err_t wifi_manager_init(void) {
  if (s_initialized) {
    ESP_LOGW(TAG, "WiFi manager already initialized — skipping re-init");
    return ESP_OK;
  }

  const app_settings_t *cfg = settings_get();
  ESP_LOGI(TAG, "Initializing WiFi AP: %s", cfg->ap_ssid);

  esp_netif_t *ap_netif = esp_netif_create_default_wifi_ap();
  esp_netif_t *sta_netif = esp_netif_create_default_wifi_sta();

  esp_netif_set_hostname(ap_netif, "viper");
  esp_netif_set_hostname(sta_netif, "viper");

  wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));

  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));

  wifi_config_t wifi_config = {0};
  wifi_config.ap.max_connection = WIFI_AP_MAX_CONN;
  wifi_config.ap.authmode = WIFI_AUTH_WPA2_PSK;
  wifi_config.ap.pmf_cfg.required = false;

  strncpy((char *)wifi_config.ap.ssid, cfg->ap_ssid,
          sizeof(wifi_config.ap.ssid) - 1);
  wifi_config.ap.ssid_len = strlen(cfg->ap_ssid);
  strncpy((char *)wifi_config.ap.password, cfg->ap_password,
          sizeof(wifi_config.ap.password) - 1);
  wifi_config.ap.channel = cfg->ap_channel;

  if (strlen(cfg->ap_password) == 0) {
    wifi_config.ap.authmode = WIFI_AUTH_OPEN;
  }

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wifi_config));

  if (cfg->auto_randomize_mac) {
    wifi_manager_randomize_mac();
  }

  ESP_ERROR_CHECK(esp_wifi_start());
  s_initialized = true;

  ESP_LOGI(TAG, "WiFi AP started. SSID: %s, Channel: %d", cfg->ap_ssid,
           cfg->ap_channel);
  ESP_LOGI(TAG, "Connect and navigate to http://192.168.4.1");

  return ESP_OK;
}

esp_err_t wifi_manager_apply_ap_config(const char *ssid, const char *password,
                                       uint8_t channel) {
  if (!s_initialized || ssid == NULL) {
    return ESP_ERR_INVALID_STATE;
  }

  wifi_config_t wifi_config = {0};
  esp_err_t err = esp_wifi_get_config(WIFI_IF_AP, &wifi_config);
  if (err != ESP_OK) {
    return err;
  }

  strncpy((char *)wifi_config.ap.ssid, ssid, sizeof(wifi_config.ap.ssid) - 1);
  wifi_config.ap.ssid[sizeof(wifi_config.ap.ssid) - 1] = '\0';
  wifi_config.ap.ssid_len = strlen((char *)wifi_config.ap.ssid);

  if (password == NULL || password[0] == '\0') {
    wifi_config.ap.password[0] = '\0';
    wifi_config.ap.authmode = WIFI_AUTH_OPEN;
  } else {
    strncpy((char *)wifi_config.ap.password, password,
            sizeof(wifi_config.ap.password) - 1);
    wifi_config.ap.password[sizeof(wifi_config.ap.password) - 1] = '\0';
    wifi_config.ap.authmode = WIFI_AUTH_WPA2_PSK;
  }

  if (channel > 0 && channel <= 13) {
    wifi_config.ap.channel = channel;
  }

  wifi_config.ap.max_connection = WIFI_AP_MAX_CONN;
  wifi_config.ap.pmf_cfg.required = false;

  err = esp_wifi_set_config(WIFI_IF_AP, &wifi_config);
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Failed to apply AP config: %s", esp_err_to_name(err));
    return err;
  }

  ESP_LOGI(TAG, "AP reconfigured: SSID='%s' open=%d ch=%d", wifi_config.ap.ssid,
           wifi_config.ap.authmode == WIFI_AUTH_OPEN, wifi_config.ap.channel);
  return ESP_OK;
}

void wifi_manager_restore_ap_channel(void) {
  const app_settings_t *cfg = settings_get();
  uint8_t ch = cfg->ap_channel ? cfg->ap_channel : 1;
  esp_err_t err = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  if (err == ESP_OK) {
    ESP_LOGI(TAG, "Radio returned to AP channel %d", ch);
  } else {
    ESP_LOGW(TAG, "Failed to restore AP channel %d: %s", ch,
             esp_err_to_name(err));
  }
}

uint8_t wifi_manager_get_ap_channel(void) {
  const app_settings_t *cfg = settings_get();
  return cfg->ap_channel ? cfg->ap_channel : 1;
}

int wifi_manager_get_sta_count(void) { return s_connected_stations; }

int wifi_manager_get_clients(wifi_client_info_t *out_clients, int max_clients) {
  int count = (s_client_count < max_clients) ? s_client_count : max_clients;
  for (int i = 0; i < count; i++) {
    out_clients[i] = s_clients[i];
  }
  return count;
}

esp_err_t wifi_manager_randomize_mac(void) {
  uint8_t mac[6];
  esp_fill_random(mac, 6);
  /* Set locally administered and unicast bits */
  mac[0] = (mac[0] & 0xFC) | 0x02;

  /* If WiFi is already started, we need to stop it first */
  wifi_mode_t mode;
  if (esp_wifi_get_mode(&mode) == ESP_OK) {
    esp_wifi_stop();
    esp_err_t err = esp_wifi_set_mac(WIFI_IF_AP, mac);
    esp_wifi_start();

    if (err == ESP_OK) {
      ESP_LOGI(TAG, "MAC address randomized to: " MACSTR, MAC2STR(mac));
    } else {
      ESP_LOGE(TAG, "Failed to randomize MAC: %d", err);
    }
    return err;
  }

  /* Otherwise just set it (will be used on next start) */
  return esp_wifi_set_mac(WIFI_IF_AP, mac);
}
