#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>

/**
 * Start the packet monitor in promiscuous mode.
 */
esp_err_t packet_monitor_start(bool save_pcap);

/**
 * Stop packet monitoring.
 */
esp_err_t packet_monitor_stop(void);

/**
 * Check if packet monitor is running.
 */
bool packet_monitor_is_running(void);

/**
 * Get current packet statistics as cJSON object.
 * Caller must free the returned cJSON object.
 */
cJSON *packet_monitor_get_stats(void);

/**
 * Reset packet statistics.
 */
void packet_monitor_reset_stats(void);
