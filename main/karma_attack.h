#pragma once
#include "esp_err.h"
#include <stdbool.h>

/**
 * Initialize and start the WiFi Karma Attack.
 * This will sniff Probe Requests, and dynamically clone the requested SSID
 * so that the victim device auto-connects to our AP instead.
 */
esp_err_t karma_attack_start(void);

/**
 * Stop the Karma Attack.
 */
esp_err_t karma_attack_stop(void);

/**
 * Check if the Karma Attack is active.
 */
bool karma_attack_is_running(void);
