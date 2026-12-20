#pragma once

#include "cJSON.h"
#include "esp_err.h"


/**
 * Start a WiFi scan and return results as a cJSON array.
 * Caller must free the returned cJSON object.
 */
cJSON *wifi_scanner_scan(void);
