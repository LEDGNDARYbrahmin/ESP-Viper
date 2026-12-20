#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include <stdio.h>

#include "ble_scanner.h"
#include "ble_spam.h"
#include "captive_dns.h"
#include "dns_spoof.h"
#include "ids_monitor.h"
#include "power_mgr.h"
#include "settings_mgr.h"
#include "web_server.h"
#include "wifi_manager.h"
#include "beacon_spam.h"
#include "wifi_jammer.h"
#include "packet_monitor.h"
#include "probe_monitor.h"
#include "pmkid_capture.h"
#include "wifi_deauth.h"
#include "wps_attack.h"
#include "karma_attack.h"
#include "auto_pwn.h"
#include "rogue_ap.h"


static const char *TAG = "main";

void app_main(void) {
  ESP_LOGI(TAG, "╔══════════════════════════════════════╗");
  ESP_LOGI(TAG, "║        VIPER · ESP32-S3              ║");
  ESP_LOGI(TAG, "║     >> For Authorized Use Only <<    ║");
  ESP_LOGI(TAG, "╚══════════════════════════════════════╝");

  /* Initialize NVS — required for WiFi and Settings */
  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
      ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    ret = nvs_flash_init();
  }
  ESP_ERROR_CHECK(ret);

  ESP_ERROR_CHECK(settings_init());
  ESP_ERROR_CHECK(ids_monitor_init());

  /* Initialize DNS spoof rule engine */
  ESP_ERROR_CHECK(dns_spoof_init());

  /* Initialize TCP/IP and event loop */
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());

  /* Start WiFi AP */
  ESP_ERROR_CHECK(wifi_manager_init());

  /* Initialize BLE */
  ESP_ERROR_CHECK(ble_scanner_init());
  ESP_ERROR_CHECK(ble_spam_init());

  /* Log available modules - these use _start() functions when triggered via web UI */
  ESP_LOGI(TAG, "Modules loaded: beacon_spam, wifi_jammer, packet_monitor, probe_monitor, pmkid_capture, wifi_deauth, wps_attack, karma_attack, auto_pwn, rogue_ap");

  /* Start web server */
  ESP_ERROR_CHECK(web_server_init());

  const app_settings_t *cfg = settings_get();

  /* ALWAYS run captive DNS so the admin dashboard pops up automatically */
  captive_dns_start();

  /* Initialize power manager — BOOT button deep sleep toggle
   * Must be after other init so GPIO ISR service is available */
  ESP_ERROR_CHECK(power_mgr_init());

  /* Check wake reason */
  if (power_mgr_was_deep_sleep_wake()) {
    ESP_LOGI(TAG, "★ Resumed from deep sleep — all modules re-initialized");
  }

  ESP_LOGI(TAG, "═══════════════════════════════════════");
  ESP_LOGI(TAG, " System ready!");
  ESP_LOGI(TAG, " Connect to WiFi: %s", cfg->ap_ssid);
  ESP_LOGI(TAG, " Password: %s", cfg->ap_password);
  ESP_LOGI(TAG, " Open: http://192.168.4.1");
  ESP_LOGI(TAG, " Long-press BOOT button = Power Off");
  ESP_LOGI(TAG, "═══════════════════════════════════════");
}
