#pragma once

#include "esp_err.h"
#include "esp_wifi_types.h"
#include <stdbool.h>
#include <stddef.h>

/**
 * @brief Initialize the Intrusion Detection System
 */
esp_err_t ids_monitor_init(void);

/**
 * @brief Pass a raw packet to the IDS for analysis.
 * Called automatically by sniffer_mux when any sniffer is active.
 */
void ids_monitor_process_packet(void *buf, wifi_promiscuous_pkt_type_t type);

/**
 * @brief Check if an alert was triggered (does not clear).
 */
bool ids_monitor_get_alert(char *desc_buf, size_t buf_len);

/**
 * @brief Clear the latched alert after the UI has displayed it.
 */
void ids_monitor_clear_alert(void);
