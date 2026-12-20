#pragma once

#include "esp_err.h"

/**
 * Start the Captive Portal DNS Server (intercepts all DNS queries and returns
 * the ESP32 IP).
 */
esp_err_t captive_dns_start(void);

/**
 * Stop the Captive Portal DNS Server.
 */
esp_err_t captive_dns_stop(void);
