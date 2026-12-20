#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

/**
 * Valid states for Auto-Pwn
 */
typedef enum {
  AUTOPWN_STATE_IDLE,
  AUTOPWN_STATE_ATTACKING,
  AUTOPWN_STATE_WAIT_CREDENTIALS,
  AUTOPWN_STATE_DONE
} autopwn_state_t;

/**
 * Start the Auto-Pwn chain on a specific target AP.
 * @param bssid The MAC address of the target AP.
 * @param channel The channel of the target AP.
 */
esp_err_t auto_pwn_start(const uint8_t *bssid, uint8_t channel);

/**
 * Stop the Auto-Pwn chain.
 */
esp_err_t auto_pwn_stop(void);

/**
 * Get current state of the Auto-Pwn module.
 */
autopwn_state_t auto_pwn_get_state(void);
