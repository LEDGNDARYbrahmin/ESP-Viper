#pragma once

#include "esp_err.h"
#include <stdbool.h>

/**
 * Start sending deauth frames.
 * @param bssid Target AP MAC address (NULL for broadcast)
 * @param client_mac Target Client MAC address (NULL for broadcast)
 * @param channel Target channel (1-13). Set to 0 for Channel Hopping (Jammer).
 */
esp_err_t wifi_deauth_start(const uint8_t *bssid, const uint8_t *client_mac,
                            uint8_t channel);

/**
 * Stop the deauthentication attack.
 */
esp_err_t wifi_deauth_stop(void);

/**
 * Check if deauth is currently running.
 */
bool wifi_deauth_is_running(void);

/**
 * Get the number of deauth frames sent.
 */
uint32_t wifi_deauth_get_count(void);
