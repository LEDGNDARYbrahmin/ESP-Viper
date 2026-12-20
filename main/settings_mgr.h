#pragma once

#include "esp_err.h"
#include <stdbool.h>

#define MAX_SSID_LEN 32
#define MAX_PASS_LEN 64

typedef struct {
  char ap_ssid[MAX_SSID_LEN + 1];
  char ap_password[MAX_PASS_LEN + 1];
  uint8_t ap_channel;
  bool evil_portal_enabled;
  bool auto_randomize_mac;
  char portal_template[32];
} app_settings_t;

/**
 * Initialize NVS and load settings. If no settings exist,
 * populates with defaults.
 */
esp_err_t settings_init(void);

/**
 * Get current settings.
 */
const app_settings_t *settings_get(void);

/**
 * Save updated settings to NVS.
 */
esp_err_t settings_save(const app_settings_t *new_settings);

/**
 * Reset settings to default values.
 */
esp_err_t settings_reset(void);
