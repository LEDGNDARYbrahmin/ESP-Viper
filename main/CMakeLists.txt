set(SOURCES
    "main.c"
    "wifi_manager.c"
    "web_server.c"
    "wifi_scanner.c"
    "ble_scanner.c"
    "packet_monitor.c"
    "wifi_deauth.c"
    "beacon_spam.c"
    "probe_monitor.c"
    "settings_mgr.c"
    "captive_dns.c"
    "pcap_writer.c"
    "pmkid_capture.c"
    "karma_attack.c"
    "ble_spam.c"
    "ids_monitor.c"
    "auto_pwn.c"
    "wifi_jammer.c"
    "rogue_ap.c"
    "wps_attack.c"
    "dns_spoof.c"
    "power_mgr.c"
    "sniffer_mux.c"
    "raw_tx_patch.c"
)

idf_component_register(SRCS ${SOURCES}
                    INCLUDE_DIRS "."
                    REQUIRES esp_wifi esp_netif esp_http_server nvs_flash
                             esp_event driver bt spiffs json wpa_supplicant)
