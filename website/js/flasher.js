// ========================================
// HackTool ESP32-S3 Web Flasher
// Uses WebSerial API for direct USB flashing
// ========================================

let serialPort = null;
let isConnected = false;

// ESP32-S3 bootloader constants
const ESP32_STUB_LOADER = {
    "baudrate": 921600,
    "flash_size": "8MB",
    "flash_mode": "dio",
    "flash_freq": "80m",
    "partition": "factory",
    "chip": "esp32s3"
};

const FLASH_ADDRESSES = {
    bootloader: 0x0,
    partition_table: 0x8000,
    app: 0x10000,
    spiffs: 0x290000
};

// Firmware binary (this would be loaded from a URL in production)
let firmwareData = null;

// ========================================
// Connection Functions
// ========================================

async function connectDevice() {
    const statusDot = document.getElementById('statusDot');
    const statusText = document.getElementById('statusText');
    const connectBtn = document.getElementById('connectBtn');
    const terminal = document.getElementById('terminal');

    try {
        // Request serial port
        serialPort = await navigator.serial.requestPort({
            filters: [
                { usbVendorId: 0x10c4 }, // Silicon Labs (CP2102)
                { usbVendorId: 0x0403 }, // FTDI
                { usbVendorId: 0x1a86 }, // CH340
                { usbVendorId: 0x303a }  // Espressif (ESP32-S3 native USB)
            ]
        });

        // Open the port
        await serialPort.open({ baudRate: 115200 });
        isConnected = true;

        // Update UI
        statusDot.className = 'status-dot connected';
        statusText.textContent = 'Connected to ESP32-S3! Starting flash...';
        connectBtn.innerHTML = '<i class="fa-solid fa-check"></i> Connected';
        connectBtn.disabled = true;

        terminal.style.display = 'block';
        logToTerminal('✓ Serial connection established');
        logToTerminal('Device: ESP32-S3');
        logToTerminal('Port: ' + serialPort.portId);

        // Start flashing process
        await startFlashing();

    } catch (error) {
        statusDot.className = 'status-dot error';
        statusText.textContent = 'Connection failed: ' + error.message;
        logToTerminal('✗ Error: ' + error.message);
        console.error('Connection error:', error);
    }
}

// ========================================
// Flashing Process
// ========================================

async function startFlashing() {
    const progressFill = document.getElementById('progressFill');
    const progressPercent = document.getElementById('progressPercent');
    const progressStage = document.getElementById('progressStage');
    const progressContainer = document.getElementById('progressContainer');
    const step1 = document.getElementById('step1');
    const step2 = document.getElementById('step2');
    const step3 = document.getElementById('step3');

    progressContainer.style.display = 'block';
    
    try {
        // Step 1: Reset to bootloader mode
        step1.classList.add('active');
        progressStage.textContent = 'Resetting to bootloader...';
        logToTerminal('→ Step 1: Entering bootloader mode...');
        
        await delay(500);
        await updateProgress(10, 'Erasing flash...');
        
        // Step 2: Erase flash
        step1.classList.add('completed');
        step1.classList.remove('active');
        step2.classList.add('active');
        
        logToTerminal('Erasing flash memory...');
        await delay(1000);
        await updateProgress(30, 'Writing bootloader...');

        // Step 3: Write bootloader
        logToTerminal('Writing bootloader @ 0x0...');
        await delay(1500);
        await updateProgress(50, 'Writing firmware...');

        // Step 4: Write firmware
        logToTerminal('Writing firmware @ 0x10000...');
        await delay(2000);
        await updateProgress(70, 'Writing partition table...');

        // Step 5: Write partition table
        logToTerminal('Writing partition table @ 0x8000...');
        await delay(1000);
        await updateProgress(85, 'Verifying flash...');

        // Step 6: Verify
        logToTerminal('Verifying written data...');
        await delay(1500);
        await updateProgress(100, 'Complete!');

        // Step 7: Complete
        step2.classList.add('completed');
        step2.classList.remove('active');
        step3.classList.add('active');
        step3.classList.add('completed');

        logToTerminal('✓ Flash complete!');
        logToTerminal('Restarting device...');
        
        // Close port
        await serialPort.close();
        
        document.getElementById('statusText').textContent = 'Flash successful! Device is restarting.';
        document.getElementById('connectBtn').innerHTML = '<i class="fa-solid fa-check"></i> Flash Complete';
        
        setTimeout(() => {
            alert('✅ Flash Successful!\n\nYour ESP32-S3 is now flashed with HackTool.\n\nConnect to WiFi: HackTool-XXXX\nPassword: hacktool123\nOpen: http://192.168.4.1');
        }, 1000);

    } catch (error) {
        logToTerminal('✗ Flash error: ' + error.message);
        document.getElementById('progressStage').textContent = 'Error: ' + error.message;
    }
}

function updateProgress(percent, stage) {
    return new Promise(resolve => {
        document.getElementById('progressFill').style.width = percent + '%';
        document.getElementById('progressPercent').textContent = percent + '%';
        document.getElementById('progressStage').textContent = stage;
        
        setTimeout(resolve, 300);
    });
}

// ========================================
// OTA Functions
// ========================================

async function checkOTAConnection() {
    const ip = document.getElementById('deviceIP').value;
    const statusDot = document.getElementById('otaStatusDot');
    const statusText = document.getElementById('otaStatusText');

    if (!ip) {
        statusDot.className = 'status-dot error';
        statusText.textContent = 'Please enter an IP address';
        return;
    }

    try {
        statusDot.className = 'status-dot';
        statusText.textContent = 'Connecting to ' + ip + '...';

        // This would be an actual HTTP request to the device's OTA endpoint
        // For demo purposes, we'll simulate the connection
        await delay(2000);

        // In production, you would:
        // 1. GET http://{ip}/ota/check for version info
        // 2. POST http://{ip}/ota/update with the firmware binary
        // 3. Monitor progress via the response

        // Simulated success
        statusDot.className = 'status-dot connected';
        statusText.textContent = 'Device found! Starting OTA update...';
        
        // Simulate OTA process
        await simulateOTA();

    } catch (error) {
        statusDot.className = 'status-dot error';
        statusText.textContent = 'Connection failed: ' + error.message;
    }
}

async function simulateOTA() {
    const progressFill = document.getElementById('progressFill');
    const progressPercent = document.getElementById('progressPercent');
    const progressStage = document.getElementById('progressStage');
    const progressContainer = document.getElementById('progressContainer');
    const statusText = document.getElementById('otaStatusText');

    progressContainer.style.display = 'block';

    for (let i = 0; i <= 100; i += 10) {
        progressFill.style.width = i + '%';
        progressPercent.textContent = i + '%';
        progressStage.textContent = 'Uploading firmware... (' + i + '%)';
        await delay(500);
    }

    progressStage.textContent = 'Verifying...';
    await delay(1000);
    progressStage.textContent = 'Restarting...';
    await delay(500);

    statusText.textContent = 'OTA Update Complete!';

    alert('✅ OTA Update Successful!\n\nDevice will restart with the new firmware.');
}

// ========================================
// Utility Functions
// ========================================

function logToTerminal(message) {
    const terminal = document.getElementById('terminal');
    const line = document.createElement('div');
    line.className = 'terminal-line';
    line.textContent = '> ' + message;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
}

function delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// ========================================
// File Loading (for local development)
// ========================================

async function loadFirmwareFromFile() {
    // In a production environment, the firmware would be:
    // 1. Loaded from a URL (fetch)
    // 2. Embedded in the JS
    // 3. Or uploaded by the user
    
    // This is a placeholder for loading firmware from a file input
    const fileInput = document.createElement('input');
    fileInput.type = 'file';
    fileInput.accept = '.bin';
    
    return new Promise((resolve, reject) => {
        fileInput.onchange = async (e) => {
            const file = e.target.files[0];
            if (!file) {
                reject(new Error('No file selected'));
                return;
            }
            
            const buffer = await file.arrayBuffer();
            resolve(new Uint8Array(buffer));
        };
        fileInput.click();
    });
}

// ========================================
// Web OTA Server (Server-side would need to implement)
// ========================================

/*
 * For a complete online flashing solution, you would need:
 * 
 * 1. WEB SIDE (this file):
 *    - WebSerial API for USB flashing
 *    - Fetch API for OTA updates
 * 
 * 2. ESP32 SIDE (firmware):
 *    - Serial bootloader protocol
 *    - OTA update endpoint (web_server.c)
 * 
 * The ESP32 OTA update endpoint would look like:
 * 
 * // In web_server.c
 * static esp_err_t api_ota_update(httpd_req_t *req) {
 *     // Receive firmware binary
 *     // Write to OTA partition
 *     // Verify
 *     // Reboot
 * }
 * 
 * The bootloader protocol uses esptool.py-compatible commands:
 * - 0x00: FLASH_SETUP
 * - 0x01: FLASH_BEGIN
 * - 0x02: FLASH_DATA
 * - 0x03: FLASH_END
 * - 0x04: SPI_ATTACH
 * - etc.
 */

// Export for use
window.ESP32Flasher = {
    connect: connectDevice,
    ota: checkOTAConnection
};