#pragma once
#include "cJSON.h"
#include "esp_err.h"
#include <stdbool.h>


/**
 * Start PMKID capture.
 * @param target_bssid  Optional AP MAC to actively solicit (NULL/all-zero =
 *                       passive sniffing only — no deauth frames are sent).
 * @param channel        Channel to tune the radio to (0 = stay on the current
 *                       AP channel).
 *
 * In active mode the module parks on the target's channel and periodically
 * broadcasts deauth frames at the target AP so its clients re-associate,
 * prompting the AP to emit an EAPOL message-1 that carries the PMKID.
 */
esp_err_t pmkid_capture_start(const uint8_t *target_bssid, uint8_t channel);
esp_err_t pmkid_capture_stop(void);
bool pmkid_capture_is_running(void);
cJSON *pmkid_capture_get_results(void);
void pmkid_capture_clear(void);
