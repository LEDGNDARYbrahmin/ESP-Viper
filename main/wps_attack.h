#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * Start WPS PIN attack against a target AP.
 * @param bssid   Target AP's MAC address (6 bytes)
 * @param channel Target AP's channel
 */
esp_err_t wps_attack_start(const uint8_t *bssid, uint8_t channel);

/**
 * Stop the WPS attack.
 */
esp_err_t wps_attack_stop(void);

/**
 * Check if a WPS attack is in progress.
 */
bool wps_attack_is_running(void);

/**
 * Get attack status as cJSON.
 * Contains: running, pins_tried, current_pin, success, cracked_pin.
 */
cJSON *wps_attack_get_status(void);
