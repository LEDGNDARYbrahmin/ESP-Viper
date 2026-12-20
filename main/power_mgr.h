#pragma once

#include <stdbool.h>
#include "esp_err.h"

/**
 * Initialize the power manager.
 * Configures GPIO0 (BOOT button) for deep sleep toggle:
 *   - Long press (>2s): enters deep sleep
 *   - Press BOOT again to wake (RTC ext0 wakeup)
 */
esp_err_t power_mgr_init(void);

/**
 * Manually trigger deep sleep (callable from web API).
 */
void power_mgr_shutdown(void);

/**
 * Returns true if this boot was a wake from deep sleep.
 */
bool power_mgr_was_deep_sleep_wake(void);
