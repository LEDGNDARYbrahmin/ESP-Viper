# ESP-Viper

An ESP32-S3 wireless security research and network auditing firmware built with **ESP-IDF**, featuring a self-hosted web dashboard, real-time WiFi/BLE monitoring, packet capture, and modular testing utilities.

> **Disclaimer:** This project is intended strictly for **authorized security testing, research, and educational purposes** on networks and devices you own or have explicit written permission to test. Unauthorized use against third-party networks or devices is illegal and unethical.

---

## Features

### Reconnaissance & Monitoring
- **WiFi Scanner** (`wifi_scanner`) — Scan nearby 2.4 GHz access points, channels, RSSI, and security modes.
- **BLE Scanner** (`ble_scanner`) — Discover nearby Bluetooth Low Energy devices via NimBLE.
- **Packet Monitor & PCAP Export** (`packet_monitor`, `pcap_writer`, `sniffer_mux`) — Promiscuous packet statistics and PCAP capture support.
- **Probe Monitor** (`probe_monitor`) — Observe WiFi probe requests broadcast by nearby stations.
- **Rogue AP Scanner** (`rogue_ap`) — Detect suspicious or duplicate access points.
- **IDS Monitor** (`ids_monitor`) — Real-time wireless intrusion detection alerts in the dashboard.

### Wireless Auditing Modules
- **WiFi Deauther** (`wifi_deauth`, `raw_tx_patch`) — Targeted deauthentication frame testing.
- **Beacon Spam** (`beacon_spam`) — Broadcast custom or randomized SSIDs.
- **BLE Spam** (`ble_spam`) — Bluetooth Low Energy advertisement testing.
- **PMKID Capture** (`pmkid_capture`) — Capture RSN PMKID frames for authorized WPA2 auditing.
- **WiFi Karma** (`karma_attack`) — Probe-response AP simulation.
- **WiFi Jammer** (`wifi_jammer`) — Channel interference testing.
- **WPS Testing** (`wps_attack`) — WPS vulnerability auditing module.
- **Captive Portal & DNS Spoofing** (`captive_dns`, `dns_spoof`) — Configurable DNS rules and captive portal templates (`main/web/portal_*.html`).
- **Auto Module** (`auto_pwn`) — Automated multi-step wireless assessment workflow.

### System & Interface
- **Embedded Web Dashboard** (`web_server`, `main/web/`) — Served from SPIFFS with automatic captive-portal redirect.
- **Persistent Settings** (`settings_mgr`) — AP SSID, password, channel, MAC randomization, and portal settings stored in NVS.
- **Power Management** (`power_mgr`) — Long-press `BOOT` (GPIO0, >2s) to enter deep sleep; press `BOOT` again to wake via RTC `ext0`.
- **Companion Website & Flasher** (`website/`) — Static landing page and web flasher interface.

---

## Hardware & Target Configuration

Configured in `sdkconfig.defaults` and `partitions.csv`:

| Parameter | Configuration |
| --- | --- |
| **Target MCU** | ESP32-S3 (tested on Waveshare ESP32-S3 N16R2) |
| **CPU Frequency** | 240 MHz |
| **Flash** | 16 MB QIO @ 80 MHz |
| **PSRAM** | 2 MB Quad PSRAM @ 80 MHz |
| **Bluetooth Stack** | NimBLE (Central, Observer, Peripheral, Broadcaster) |
| **Partition Layout** | `factory` (4 MB), `ota_0` (4 MB), `storage` SPIFFS (3 MB), `nvs`, `phy_init` |

---

## Project Structure

```text
.
├── CMakeLists.txt          # Top-level ESP-IDF project & SPIFFS image config
├── partitions.csv          # Custom 16 MB flash partition table
├── sdkconfig.defaults      # Default ESP32-S3 hardware, WiFi, BLE, and PSRAM config
├── dependencies.lock       # ESP-IDF component dependency lockfile
├── main/                   # Core firmware modules (C)
│   ├── main.c              # Entry point & subsystem initialization
│   ├── web_server.c        # HTTP server & REST API endpoints
│   ├── wifi_manager.c      # SoftAP/STA management
│   ├── ...                 # WiFi, BLE, sniffer, IDS, DNS, and power modules
│   └── web/                # Embedded SPIFFS web dashboard & portal templates
├── website/                # Companion landing page & web flasher
└── docs/                   # Static docs assets
```

---

## Getting Started

### Prerequisites
- [ESP-IDF v5.5+](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/get-started/) installed and exported in your shell environment.
- An **ESP32-S3** board with 16 MB Flash (and optional PSRAM).

### Build & Flash

```bash
# 1. Clone the repository
git clone https://github.com/LEDGNDARYbrahmin/ESP-Viper.git
cd ESP-Viper

# 2. Set target to ESP32-S3
idf.py set-target esp32s3

# 3. Build firmware and SPIFFS web image
idf.py build

# 4. Flash and open serial monitor (replace PORT with e.g. COM4 or /dev/ttyACM0)
idf.py -p <PORT> flash monitor
```

### Connecting to the Dashboard

Once booted, ESP-Viper starts its management SoftAP and captive DNS:

- **WiFi SSID:** `Viper`
- **Password:** `hack1234`
- **Dashboard URL:** `http://192.168.4.1`

> You can customize the AP SSID, password, and channel from the **Settings** page in the web UI (persisted in NVS).

### Power Controls
- **Power Off (Deep Sleep):** Hold the `BOOT` button (GPIO0) for more than 2 seconds.
- **Wake Up:** Press the `BOOT` button once.

---

## Companion Website

To preview the static site in `website/` locally:

```bash
cd website
npm run dev
```

---

## License

Licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE). Intended strictly for educational and authorized security research use only.
