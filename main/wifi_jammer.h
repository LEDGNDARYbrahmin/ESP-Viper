#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

typedef enum {
  JAMMER_MODE_DEAUTH_ALL = 0, /* Broadcast deauth on every channel */
  JAMMER_MODE_TARGETED,       /* Deauth + disassoc to specific BSSIDs found */
  JAMMER_MODE_COMBINED,       /* Deauth all + beacon flood noise */
} jammer_mode_t;

/**
 * Start the WiFi jammer.
 * @param mode   Jamming mode
 * @param dwell_ms  Dwell time per channel in ms (0 = default 50ms)
 */
esp_err_t wifi_jammer_start(jammer_mode_t mode, uint16_t dwell_ms);

/**
 * Stop the WiFi jammer.
 */
esp_err_t wifi_jammer_stop(void);

/**
 * Check if the jammer is currently running.
 */
bool wifi_jammer_is_running(void);

/**
 * Get jammer statistics as cJSON object.
 * Caller must NOT free the returned object — send_json handles it.
 */
cJSON *wifi_jammer_get_stats(void);
