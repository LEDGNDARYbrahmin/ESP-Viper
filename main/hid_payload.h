#pragma once
#include "esp_err.h"
#include <stdbool.h>

/**
 * Initialize the USB HID device (keyboard emulator).
 * ESP32-S3 required for native USB.
 */
esp_err_t hid_payload_init(void);

/**
 * Execute a Duckyscript-like payload string.
 * This runs asynchronously.
 */
esp_err_t hid_payload_execute(const char *payload);

/**
 * Check if a payload is currently executing.
 */
bool hid_payload_is_running(void);

/**
 * Get progress of current payload execution (0-100%).
 */
uint8_t hid_payload_get_progress(void);
