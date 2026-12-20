#pragma once

#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>


/**
 * Open a PCAP file in SPIFFS and write the global header.
 * Will overwrite existing file.
 */
esp_err_t pcap_writer_open(void);

/**
 * Write a raw 802.11 frame to the open PCAP file.
 * Returns ESP_ERR_NO_MEM if file size limit is reached.
 */
esp_err_t pcap_writer_write_packet(const uint8_t *payload, uint32_t length);

/**
 * Close the PCAP file.
 */
esp_err_t pcap_writer_close(void);

/**
 * Check if the PCAP file is currently open for writing.
 */
bool pcap_writer_is_open(void);

/**
 * Get the current size of the PCAP file in bytes.
 */
uint32_t pcap_writer_get_size(void);
