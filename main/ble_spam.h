#pragma once

#include "esp_err.h"
#include <stdbool.h>

/**
 * Initialize the BLE spammer module (requires NimBLE to be initialized).
 */
esp_err_t ble_spam_init(void);

/**
 * Start broadcasting BLE spam payloads (e.g., Apple drop, Samsung popups).
 */
esp_err_t ble_spam_start(void);

/**
 * Stop broadcasting BLE spam payloads.
 */
esp_err_t ble_spam_stop(void);

/**
 * Check if the BLE spammer is currently active.
 */
bool ble_spam_is_running(void);
