#include "settings_mgr.h"
#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include <string.h>

static const char *TAG = "settings";
static app_settings_t s_settings;
static bool s_initialized = false;

#define NVS_NAMESPACE "hacktool"

static void load_defaults(void) {
  strncpy(s_settings.ap_ssid, "Viper", MAX_SSID_LEN);
  strncpy(s_settings.ap_password, "hack1234", MAX_PASS_LEN);
  s_settings.ap_channel = 1;
  s_settings.evil_portal_enabled = false;
  s_settings.auto_randomize_mac = false;
  strncpy(s_settings.portal_template, "/portal_generic.html",
          sizeof(s_settings.portal_template) - 1);
  s_settings.portal_template[sizeof(s_settings.portal_template) - 1] = '\0';
}

esp_err_t settings_init(void) {
  if (s_initialized)
    return ESP_OK;

  load_defaults(); // Fallback

  nvs_handle_t my_handle;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &my_handle);
  if (err == ESP_OK) {
    size_t required_size = sizeof(app_settings_t);
    err = nvs_get_blob(my_handle, "config", &s_settings, &required_size);
    if (err != ESP_OK || required_size != sizeof(app_settings_t)) {
      ESP_LOGW(TAG, "Failed to read config, using defaults");
      load_defaults();
    } else {
      ESP_LOGI(TAG, "Settings loaded from NVS");
    }
    nvs_close(my_handle);
  } else {
    ESP_LOGI(TAG, "No NVS config found, using defaults");
  }

  s_initialized = true;
  return ESP_OK;
}

const app_settings_t *settings_get(void) {
  if (!s_initialized)
    settings_init();
  return &s_settings;
}

esp_err_t settings_save(const app_settings_t *new_settings) {
  memcpy(&s_settings, new_settings, sizeof(app_settings_t));

  nvs_handle_t my_handle;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &my_handle);
  if (err != ESP_OK)
    return err;

  err = nvs_set_blob(my_handle, "config", &s_settings, sizeof(app_settings_t));
  if (err == ESP_OK) {
    err = nvs_commit(my_handle);
  }
  nvs_close(my_handle);

  ESP_LOGI(TAG, "Settings saved to NVS");
  return err;
}

esp_err_t settings_reset(void) {
  load_defaults();
  return settings_save(&s_settings);
}
