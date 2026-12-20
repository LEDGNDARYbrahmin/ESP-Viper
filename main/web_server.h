#pragma once

#include "esp_err.h"

/**
 * Initialize and start the HTTP web server.
 * Serves web UI from SPIFFS and registers all API endpoints.
 */
esp_err_t web_server_init(void);
