#include "dns_spoof.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include <string.h>

static const char *TAG = "dns_spoof";

/* ─── Spoof Rules ───────────────────────────────────────────────────── */
typedef struct {
  char domain[64];
  char target_ip[16];
  bool active;
} spoof_rule_t;

static spoof_rule_t s_rules[DNS_MAX_RULES];
static int s_rule_count = 0;

/* ─── Query Log ─────────────────────────────────────────────────────── */
typedef struct {
  char source_ip[16];
  char domain[64];
  bool spoofed;
  int64_t timestamp_ms;
} dns_log_entry_t;

static dns_log_entry_t s_log[DNS_MAX_LOG];
static int s_log_count = 0;
static int s_log_head = 0; /* Circular buffer head */

esp_err_t dns_spoof_init(void) {
  memset(s_rules, 0, sizeof(s_rules));
  s_rule_count = 0;
  s_log_count = 0;
  s_log_head = 0;

  ESP_LOGI(TAG, "DNS Spoof engine initialized (max %d rules, %d log entries)",
           DNS_MAX_RULES, DNS_MAX_LOG);
  return ESP_OK;
}

/*
 * Wildcard domain matching.
 * Supports patterns like:
 *   "*.google.com"  → matches "www.google.com", "mail.google.com"
 *   "facebook.com"  → exact match
 *   "*"             → matches everything
 */
static bool domain_matches(const char *pattern, const char *domain) {
  /* Exact match */
  if (strcasecmp(pattern, domain) == 0)
    return true;

  /* Wildcard "*" matches everything */
  if (strcmp(pattern, "*") == 0)
    return true;

  /* Wildcard prefix "*.example.com" */
  if (pattern[0] == '*' && pattern[1] == '.') {
    const char *suffix = pattern + 1; /* ".example.com" */
    size_t suffix_len = strlen(suffix);
    size_t domain_len = strlen(domain);

    if (domain_len >= suffix_len) {
      /* Check if domain ends with the suffix */
      if (strcasecmp(domain + domain_len - suffix_len, suffix) == 0) {
        return true;
      }
    }

    /* Also match the base domain itself (e.g. "*.google.com" matches
     * "google.com") */
    if (strcasecmp(domain, pattern + 2) == 0) {
      return true;
    }
  }

  return false;
}

esp_err_t dns_spoof_add_rule(const char *domain, const char *target_ip) {
  if (s_rule_count >= DNS_MAX_RULES) {
    ESP_LOGW(TAG, "Rule limit reached (%d)", DNS_MAX_RULES);
    return ESP_ERR_NO_MEM;
  }

  /* Check if rule already exists */
  for (int i = 0; i < s_rule_count; i++) {
    if (s_rules[i].active && strcasecmp(s_rules[i].domain, domain) == 0) {
      /* Update existing rule */
      strncpy(s_rules[i].target_ip, target_ip, sizeof(s_rules[i].target_ip) - 1);
      ESP_LOGI(TAG, "Updated rule: %s → %s", domain, target_ip);
      return ESP_OK;
    }
  }

  /* Find empty slot */
  int slot = -1;
  for (int i = 0; i < DNS_MAX_RULES; i++) {
    if (!s_rules[i].active) {
      slot = i;
      break;
    }
  }

  if (slot < 0) {
    return ESP_ERR_NO_MEM;
  }

  strncpy(s_rules[slot].domain, domain, sizeof(s_rules[slot].domain) - 1);
  s_rules[slot].domain[sizeof(s_rules[slot].domain) - 1] = '\0';
  strncpy(s_rules[slot].target_ip, target_ip,
          sizeof(s_rules[slot].target_ip) - 1);
  s_rules[slot].target_ip[sizeof(s_rules[slot].target_ip) - 1] = '\0';
  s_rules[slot].active = true;

  if (slot >= s_rule_count)
    s_rule_count = slot + 1;

  ESP_LOGI(TAG, "Added rule: %s → %s", domain, target_ip);
  return ESP_OK;
}

esp_err_t dns_spoof_remove_rule(const char *domain) {
  for (int i = 0; i < s_rule_count; i++) {
    if (s_rules[i].active && strcasecmp(s_rules[i].domain, domain) == 0) {
      s_rules[i].active = false;
      ESP_LOGI(TAG, "Removed rule: %s", domain);
      return ESP_OK;
    }
  }
  ESP_LOGW(TAG, "Rule not found: %s", domain);
  return ESP_ERR_NOT_FOUND;
}

cJSON *dns_spoof_get_rules(void) {
  cJSON *arr = cJSON_CreateArray();
  for (int i = 0; i < s_rule_count; i++) {
    if (!s_rules[i].active)
      continue;
    cJSON *rule = cJSON_CreateObject();
    cJSON_AddStringToObject(rule, "domain", s_rules[i].domain);
    cJSON_AddStringToObject(rule, "targetIp", s_rules[i].target_ip);
    cJSON_AddItemToArray(arr, rule);
  }
  return arr;
}

bool dns_spoof_check(const char *domain, char *out_ip) {
  for (int i = 0; i < s_rule_count; i++) {
    if (!s_rules[i].active)
      continue;
    if (domain_matches(s_rules[i].domain, domain)) {
      strncpy(out_ip, s_rules[i].target_ip, 15);
      out_ip[15] = '\0';
      return true;
    }
  }
  return false;
}

void dns_spoof_log_query(const char *source_ip, const char *domain,
                         bool spoofed) {
  dns_log_entry_t *entry = &s_log[s_log_head];
  strncpy(entry->source_ip, source_ip, sizeof(entry->source_ip) - 1);
  entry->source_ip[sizeof(entry->source_ip) - 1] = '\0';
  strncpy(entry->domain, domain, sizeof(entry->domain) - 1);
  entry->domain[sizeof(entry->domain) - 1] = '\0';
  entry->spoofed = spoofed;
  entry->timestamp_ms = esp_timer_get_time() / 1000;

  s_log_head = (s_log_head + 1) % DNS_MAX_LOG;
  if (s_log_count < DNS_MAX_LOG)
    s_log_count++;
}

cJSON *dns_spoof_get_log(void) {
  cJSON *arr = cJSON_CreateArray();

  /* Return entries in chronological order */
  int start = (s_log_count < DNS_MAX_LOG) ? 0
                                          : s_log_head;
  for (int i = 0; i < s_log_count; i++) {
    int idx = (start + i) % DNS_MAX_LOG;
    cJSON *entry = cJSON_CreateObject();
    cJSON_AddStringToObject(entry, "sourceIp", s_log[idx].source_ip);
    cJSON_AddStringToObject(entry, "domain", s_log[idx].domain);
    cJSON_AddBoolToObject(entry, "spoofed", s_log[idx].spoofed);
    cJSON_AddNumberToObject(entry, "timestampMs",
                            (double)s_log[idx].timestamp_ms);
    cJSON_AddItemToArray(arr, entry);
  }

  return arr;
}

void dns_spoof_clear_log(void) {
  s_log_count = 0;
  s_log_head = 0;
  ESP_LOGI(TAG, "DNS query log cleared");
}
