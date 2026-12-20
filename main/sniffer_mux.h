#pragma once

#include "esp_err.h"
#include "esp_wifi_types.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*sniffer_mux_cb_t)(void *buf, wifi_promiscuous_pkt_type_t type);

/**
 * Register a promiscuous RX consumer. Multiple consumers can be active.
 * Promiscuous mode is enabled while at least one consumer is registered.
 */
esp_err_t sniffer_mux_register(sniffer_mux_cb_t cb);

/**
 * Unregister a previously registered consumer.
 * When the last consumer unregisters, promiscuous mode is disabled.
 */
esp_err_t sniffer_mux_unregister(sniffer_mux_cb_t cb);

#ifdef __cplusplus
}
#endif
