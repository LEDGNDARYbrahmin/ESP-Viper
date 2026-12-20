#pragma once

#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

#define DNS_MAX_RULES 20
#define DNS_MAX_LOG 50

/**
 * Initialize DNS spoof rule engine.
 */
esp_err_t dns_spoof_init(void);

/**
 * Add a DNS spoof rule.
 * @param domain   Domain pattern (supports * wildcard, e.g. "*.google.com")
 * @param target_ip  IP address to resolve to (e.g. "192.168.4.1")
 * @return ESP_OK on success
 */
esp_err_t dns_spoof_add_rule(const char *domain, const char *target_ip);

/**
 * Remove a DNS spoof rule by domain.
 */
esp_err_t dns_spoof_remove_rule(const char *domain);

/**
 * Get all active rules as cJSON array.
 */
cJSON *dns_spoof_get_rules(void);

/**
 * Check if a queried domain matches any spoof rule.
 * If matched, writes the target IP to out_ip and returns true.
 * @param domain  The queried domain name
 * @param out_ip  Buffer to write target IP (at least 16 bytes)
 * @return true if a rule matched
 */
bool dns_spoof_check(const char *domain, char *out_ip);

/**
 * Log a DNS query.
 */
void dns_spoof_log_query(const char *source_ip, const char *domain,
                         bool spoofed);

/**
 * Get DNS query log as cJSON array.
 */
cJSON *dns_spoof_get_log(void);

/**
 * Clear the DNS query log.
 */
void dns_spoof_clear_log(void);
