#pragma once

#include "esp_err.h"
#include <stdbool.h>

/**
 * Start beacon spam with random funny SSIDs, or Rickroll lyrics.
 */
esp_err_t beacon_spam_start(bool is_rickroll);

/**
 * Stop beacon spam.
 */
esp_err_t beacon_spam_stop(void);

/**
 * Check if beacon spam is running.
 */
bool beacon_spam_is_running(void);

/**
 * Get the number of beacons sent.
 */
uint32_t beacon_spam_get_count(void);
