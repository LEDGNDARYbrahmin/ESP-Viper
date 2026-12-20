#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>

/**
 * Start the probe request monitor.
 * Automatically switches WiFi to promiscuous mode if not already running.
 */
esp_err_t probe_monitor_start(void);

/**
 * Stop the probe request monitor.
 */
esp_err_t probe_monitor_stop(void);

/**
 * Check if probe monitor is running.
 */
bool probe_monitor_is_running(void);

/**
 * Get the list of captured probe requests as a cJSON array.
 * Caller must free the returned cJSON array via cJSON_Delete().
 */
cJSON *probe_monitor_get_results(void);

/**
 * Clear the captured probe requests history.
 */
void probe_monitor_clear(void);
