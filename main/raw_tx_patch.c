/*
 * raw_tx_patch.c
 *
 * ESP-IDF's internal Wi-Fi library calls ieee80211_raw_frame_sanity_check()
 * from inside esp_wifi_80211_tx(). On IDF 5.x it rejects "spoofed" management
 * frames (e.g. deauthentication frames whose source MAC is not our own), which
 * makes raw deauth injection silently fail (esp_wifi_80211_tx returns an error
 * and nothing is transmitted).
 *
 * By defining a strong symbol with the same name here, the linker overrides the
 * library's version so the check always passes, re-enabling raw frame injection
 * for the deauther, beacon spammer, jammer and PMKID solicitation modules.
 *
 * This is required for those offensive modules to function and must only be used
 * on networks you are authorized to test.
 */
#include <stdint.h>

int ieee80211_raw_frame_sanity_check(int32_t arg, int32_t arg2, int32_t arg3) {
  (void)arg;
  (void)arg2;
  (void)arg3;
  return 0;
}
