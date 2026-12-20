#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>

/**
 * Start rogue AP detection scan.
 * Periodically scans for duplicate SSIDs, evil twins, and MAC anomalies.
 */
esp_err_t rogue_ap_scan_start(void);

/**
 * Stop rogue AP detection.
 */
esp_err_t rogue_ap_scan_stop(void);

/**
 * Check if the scanner is running.
 */
bool rogue_ap_is_running(void);

/**
 * Get detection results as cJSON.
 * Each result contains: ssid, bssid, channel, rssi, threat_level, description.
 */
cJSON *rogue_ap_get_results(void);
