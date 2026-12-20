#pragma once

#include "esp_err.h"
#include <stdint.h>

#define WIFI_AP_MAX_CONN 4

typedef struct {
  uint8_t mac[6];
  uint32_t ip; // Placeholder for now
} wifi_client_info_t;

/**
 * Initialize WiFi in AP mode.
 * Creates the access point for the web interface.
 * Safe to call only once; subsequent calls return ESP_OK without re-init.
 */
esp_err_t wifi_manager_init(void);

/**
 * Apply new SoftAP SSID/password/channel without tearing down WiFi stack.
 * Empty password makes the AP open. Pass channel=0 to keep current channel.
 */
esp_err_t wifi_manager_apply_ap_config(const char *ssid, const char *password,
                                       uint8_t channel);

/**
 * Get the current number of connected stations.
 */
int wifi_manager_get_sta_count(void);

/**
 * Get the MAC addresses of currently connected stations.
 * Returns the number of clients written to out_clients.
 */
int wifi_manager_get_clients(wifi_client_info_t *out_clients, int max_clients);

/**
 * Change the ESP32's WiFi MAC address to a random value.
 * Must be called when interface is initialized but AP inactive,
 * or handles stopping/starting.
 */
esp_err_t wifi_manager_randomize_mac(void);

/**
 * Return the radio to the AP's configured channel.
 * Call this after a module that hopped/retuned the radio (deauth, WPS, PMKID,
 * jammer) stops, so clients connected to the dashboard AP can re-associate and
 * the web UI recovers automatically.
 */
void wifi_manager_restore_ap_channel(void);

/**
 * Get the AP's configured primary channel (from settings).
 */
uint8_t wifi_manager_get_ap_channel(void);
