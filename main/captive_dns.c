#include "captive_dns.h"
#include "dns_spoof.h"
#include "esp_log.h"
#include "lwip/err.h"
#include "lwip/netdb.h"
#include "lwip/sockets.h"
#include "lwip/sys.h"
#include <string.h>


static const char *TAG = "captive_dns";
static int s_dns_sock = -1;
static TaskHandle_t s_dns_task_handle = NULL;
static bool s_running = false;

/* DNS header structure */
typedef struct __attribute__((packed)) {
  uint16_t id;
  uint8_t flags1;
  uint8_t flags2;
  uint16_t qdcount;
  uint16_t ancount;
  uint16_t nscount;
  uint16_t arcount;
} dns_header_t;

/* DNS answer structure for A record (IPv4) */
typedef struct __attribute__((packed)) {
  uint16_t name_ptr;
  uint16_t type;
  uint16_t class;
  uint32_t ttl;
  uint16_t data_len;
  uint32_t addr;
} dns_answer_t;

/*
 * Extract queried domain name from DNS query.
 * DNS names are encoded as length-prefixed labels.
 * e.g. "\x03www\x06google\x03com\x00" → "www.google.com"
 */
static void extract_domain_name(const uint8_t *query, int query_start,
                                int max_len, char *out, int out_size) {
  int pos = query_start;
  int out_pos = 0;

  while (pos < max_len && query[pos] != 0 && out_pos < out_size - 1) {
    uint8_t label_len = query[pos];
    pos++;

    if (out_pos > 0 && out_pos < out_size - 1) {
      out[out_pos++] = '.';
    }

    for (int i = 0; i < label_len && pos < max_len && out_pos < out_size - 1;
         i++) {
      out[out_pos++] = (char)query[pos++];
    }
  }
  out[out_pos] = '\0';
}

static void dns_server_task(void *pvParameters) {
  struct sockaddr_in server_addr;
  server_addr.sin_family = AF_INET;
  server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
  server_addr.sin_port = htons(53); // DNS port

  s_dns_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
  if (s_dns_sock < 0) {
    ESP_LOGE(TAG, "Failed to create socket");
    vTaskDelete(NULL);
    return;
  }

  if (bind(s_dns_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) <
      0) {
    ESP_LOGE(TAG, "Failed to bind socket");
    close(s_dns_sock);
    vTaskDelete(NULL);
    return;
  }

  ESP_LOGI(TAG, "Captive DNS Server listening on UDP port 53");

  uint8_t rx_buffer[128];
  while (s_running) {
    struct sockaddr_in source_addr;
    socklen_t socklen = sizeof(source_addr);
    int len = recvfrom(s_dns_sock, rx_buffer, sizeof(rx_buffer) - 1, 0,
                       (struct sockaddr *)&source_addr, &socklen);

    if (len < 0) {
      ESP_LOGE(TAG, "recvfrom failed");
      break;
    }

    if (len > (int)sizeof(dns_header_t)) {
      dns_header_t *header = (dns_header_t *)rx_buffer;

      /* Only answer standard queries (opcode 0) */
      if ((header->flags1 & 0x78) == 0) {
        /* Extract domain name from query for spoof checking */
        char queried_domain[64] = {0};
        extract_domain_name(rx_buffer, sizeof(dns_header_t), len,
                            queried_domain, sizeof(queried_domain));

        /* Get source IP for logging */
        char src_ip[16];
        inet_ntoa_r(source_addr.sin_addr, src_ip, sizeof(src_ip));

        /* Set QR bit to 1 (response), set RA bit to 1 (recursion available) */
        header->flags1 |= 0x80;
        header->flags2 |= 0x80;

        header->ancount = header->qdcount; /* One answer per query */

        /* Parse query to find the end of it */
        int query_end = sizeof(dns_header_t);
        uint16_t num_questions = ntohs(header->qdcount);
        for (int i = 0; i < num_questions && query_end < len; i++) {
          /* Skip QNAME */
          while (rx_buffer[query_end] != 0 && query_end < len) {
            query_end += rx_buffer[query_end] + 1;
          }
          query_end += 5; /* Skip null byte + QTYPE (2) + QCLASS (2) */
        }

        if (query_end <= len &&
            query_end + (int)sizeof(dns_answer_t) <= (int)sizeof(rx_buffer)) {
          /* Create answer */
          dns_answer_t *answer = (dns_answer_t *)(rx_buffer + query_end);
          answer->name_ptr = htons(
              0xC000 | sizeof(dns_header_t)); /* Pointer to name in query */
          answer->type = htons(1);            /* A record */
          answer->class = htons(1);           /* IN class */
          answer->ttl = htonl(60);
          answer->data_len = htons(4);

          /*
           * Check DNS spoof rules first.
           * If a rule matches, use its target IP.
           * Otherwise, fall back to ESP32 AP IP (192.168.4.1).
           */
          char spoof_ip[16];
          bool spoofed = false;

          if (queried_domain[0] &&
              dns_spoof_check(queried_domain, spoof_ip)) {
            answer->addr = inet_addr(spoof_ip);
            spoofed = true;
            ESP_LOGD(TAG, "DNS SPOOF: %s → %s", queried_domain, spoof_ip);
          } else {
            /* Default: redirect all to ESP32 AP */
            answer->addr = inet_addr("192.168.4.1");
          }

          /* Log the query */
          if (queried_domain[0]) {
            dns_spoof_log_query(src_ip, queried_domain, spoofed);
          }

          int reply_len = query_end + sizeof(dns_answer_t);
          sendto(s_dns_sock, rx_buffer, reply_len, 0,
                 (struct sockaddr *)&source_addr, sizeof(source_addr));
        }
      }
    }
  }

  if (s_dns_sock != -1) {
    close(s_dns_sock);
    s_dns_sock = -1;
  }
  s_dns_task_handle = NULL;
  vTaskDelete(NULL);
}

esp_err_t captive_dns_start(void) {
  if (s_running)
    return ESP_OK;
  s_running = true;
  xTaskCreate(dns_server_task, "dns_server", 4096, NULL, 5, &s_dns_task_handle);
  return ESP_OK;
}

esp_err_t captive_dns_stop(void) {
  if (!s_running)
    return ESP_OK;
  s_running = false;
  if (s_dns_sock != -1) {
    /* Close socket to unblock recvfrom */
    shutdown(s_dns_sock, 0);
    close(s_dns_sock);
    s_dns_sock = -1;
  }
  return ESP_OK;
}
