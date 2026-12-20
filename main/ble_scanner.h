#pragma once

#include "cJSON.h"
#include "esp_err.h"


/**
 * Initialize BLE scanner (NimBLE).
 */
esp_err_t ble_scanner_init(void);

/**
 * Start a BLE scan and return results as cJSON array.
 * Blocks for the scan duration (default ~5 seconds).
 * Caller must free the returned cJSON object.
 */
cJSON *ble_scanner_scan(void);
