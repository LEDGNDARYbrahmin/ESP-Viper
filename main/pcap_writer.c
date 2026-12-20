#include "pcap_writer.h"
#include "esp_log.h"
#include "esp_timer.h"
#include <stdio.h>
#include <string.h>

static const char *TAG = "pcap";

#define PCAP_FILE_PATH "/spiffs/capture.pcap"
#define MAX_PCAP_SIZE (512 * 1024) /* 512 KB limit to fit in SPIFFS */

static FILE *s_pcap_file = NULL;
static uint32_t s_file_size = 0;
static bool s_is_open = false;

/* PCAP Global Header Structure */
typedef struct {
  uint32_t magic_number;
  uint16_t version_major;
  uint16_t version_minor;
  int32_t thiszone;
  uint32_t sigfigs;
  uint32_t snaplen;
  uint32_t network;
} pcap_global_header_t;

/* PCAP Packet Header Structure */
typedef struct {
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t incl_len;
  uint32_t orig_len;
} pcap_packet_header_t;

esp_err_t pcap_writer_open(void) {
  if (s_is_open)
    return ESP_OK;

  s_pcap_file = fopen(PCAP_FILE_PATH, "w");
  if (!s_pcap_file) {
    ESP_LOGE(TAG, "Failed to open PCAP file for writing");
    return ESP_FAIL;
  }

  pcap_global_header_t header = {
      .magic_number = 0xa1b2c3d4, /* Microsecond resolution PCAP */
      .version_major = 2,
      .version_minor = 4,
      .thiszone = 0,
      .sigfigs = 0,
      .snaplen = 65535,
      .network = 105 /* IEEE 802.11 */
  };

  if (fwrite(&header, 1, sizeof(header), s_pcap_file) != sizeof(header)) {
    ESP_LOGE(TAG, "Failed to write PCAP global header");
    fclose(s_pcap_file);
    s_pcap_file = NULL;
    return ESP_FAIL;
  }

  s_file_size = sizeof(header);
  s_is_open = true;
  ESP_LOGI(TAG, "PCAP capture started");
  return ESP_OK;
}

esp_err_t pcap_writer_write_packet(const uint8_t *payload, uint32_t length) {
  if (!s_is_open || !s_pcap_file)
    return ESP_FAIL;

  if (s_file_size + sizeof(pcap_packet_header_t) + length > MAX_PCAP_SIZE) {
    /* File full, close automatically to prevent SPIFFS corruption */
    ESP_LOGW(TAG, "PCAP file size limit reached, stopping capture");
    pcap_writer_close();
    return ESP_ERR_NO_MEM;
  }

  int64_t now_us = esp_timer_get_time();

  pcap_packet_header_t header = {.ts_sec = (uint32_t)(now_us / 1000000),
                                 .ts_usec = (uint32_t)(now_us % 1000000),
                                 .incl_len = length,
                                 .orig_len = length};

  if (fwrite(&header, 1, sizeof(header), s_pcap_file) != sizeof(header)) {
    return ESP_FAIL;
  }
  if (fwrite(payload, 1, length, s_pcap_file) != length) {
    return ESP_FAIL;
  }

  s_file_size += sizeof(header) + length;
  return ESP_OK;
}

esp_err_t pcap_writer_close(void) {
  if (!s_is_open)
    return ESP_OK;

  if (s_pcap_file) {
    fclose(s_pcap_file);
    s_pcap_file = NULL;
  }

  s_is_open = false;
  ESP_LOGI(TAG, "PCAP capture stopped. File size: %lu bytes",
           (unsigned long)s_file_size);
  return ESP_OK;
}

bool pcap_writer_is_open(void) { return s_is_open; }

uint32_t pcap_writer_get_size(void) { return s_file_size; }
