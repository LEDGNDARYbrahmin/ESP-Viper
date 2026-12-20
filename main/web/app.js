/* ═══════════════════════════════════════════════════════════════
   HACKTOOL ESP32-S3 — Web Interface Logic
   Handles navigation, API calls, and real-time updates
   ═══════════════════════════════════════════════════════════════ */

/* ─── Navigation ─────────────────────────────────────────────── */
const navItems = document.querySelectorAll('.nav-item');
const pages = document.querySelectorAll('.page');
const sidebar = document.getElementById('sidebar');
const mobileToggle = document.getElementById('mobile-nav-toggle');

navItems.forEach(item => {
    item.addEventListener('click', (e) => {
        e.preventDefault();
        const targetPage = item.getAttribute('data-page');

        navItems.forEach(n => n.classList.remove('active'));
        item.classList.add('active');

        pages.forEach(p => p.classList.remove('active'));
        document.getElementById('page-' + targetPage).classList.add('active');

        if (targetPage === 'settings') loadSettings();
        if (targetPage === 'clients') loadClients();

        /* Close mobile sidebar */
        sidebar.classList.remove('open');
        document.body.style.overflow = '';
    });
});

mobileToggle.addEventListener('click', () => {
    sidebar.classList.toggle('open');
    if (sidebar.classList.contains('open')) {
        document.body.style.overflow = 'hidden';
    } else {
        document.body.style.overflow = '';
    }
});

/* ─── API Helper ─────────────────────────────────────────────── */
async function api(endpoint, method = 'GET', body = null) {
    try {
        const opts = { method };
        if (body) {
            opts.headers = { 'Content-Type': 'application/json' };
            opts.body = JSON.stringify(body);
        }
        const resp = await fetch('/api' + endpoint, opts);
        return await resp.json();
    } catch (err) {
        console.error('API Error:', endpoint, err);
        return null;
    }
}

/* ─── Format Helpers ─────────────────────────────────────────── */
function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

function formatUptime(ms) {
    const s = Math.floor(ms / 1000);
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + sec + 's';
    return sec + 's';
}

function formatNumber(num) {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
}

/* ─── Signal Strength Bar ────────────────────────────────────── */
function signalBarsHTML(rssi) {
    const strength = Math.min(4, Math.max(0, Math.floor((rssi + 100) / 15)));
    let html = '<div class="signal-bars">';
    for (let i = 0; i < 4; i++) {
        const h = 4 + (i * 3);
        let cls = '';
        if (i < strength) {
            cls = strength >= 3 ? 'active' : (strength >= 2 ? 'warn' : 'weak');
        }
        html += '<div class="signal-bar ' + cls + '" style="height:' + h + 'px"></div>';
    }
    html += '</div>';
    return html;
}

/* ═══════════════ DASHBOARD ═══════════════════════════════════ */
let dashboardInterval = null;

async function updateDashboard() {
    const data = await api('/system/info');
    if (!data) return;

    document.getElementById('dash-chip').textContent = data.chip + ' (' + data.cores + ' cores)';
    document.getElementById('dash-uptime').textContent = formatUptime(data.uptimeMs);
    document.getElementById('dash-heap').textContent = formatBytes(data.freeHeap);
    document.getElementById('dash-clients').textContent = data.connectedStations;

    /* Memory bars */
    if (data.totalHeap > 0) {
        const heapUsedPct = Math.round(((data.totalHeap - data.freeHeap) / data.totalHeap) * 100);
        document.getElementById('heap-bar').style.width = heapUsedPct + '%';
        document.getElementById('heap-pct').textContent = heapUsedPct + '%';
    }

    if (data.psramTotal > 0) {
        const psramUsedPct = Math.round(((data.psramTotal - data.psramFree) / data.psramTotal) * 100);
        document.getElementById('psram-bar').style.width = psramUsedPct + '%';
        document.getElementById('psram-pct').textContent = psramUsedPct + '%';
    }

    /* Module status badges */
    setBadge('dash-pkt-status', data.packetMonitorRunning);
    setBadge('dash-probe-status', data.probeMonitorRunning);
    setBadge('dash-deauth-status', data.deauthRunning);
    setBadge('dash-beacon-status', data.beaconSpamRunning);
    setBadge('dash-jammer-status', data.jammerRunning);
    setBadge('dash-rogueap-status', data.rogueApRunning);
    setBadge('dash-wps-status', data.wpsAttackRunning);

    /* Stolen Credentials */
    const creds = await api('/portal/creds');
    if (creds && creds.length > 0) {
        const bd = document.getElementById('creds-tbody');
        bd.innerHTML = creds.map((c, i) => {
            return '<tr>' +
                '<td>' + (i + 1) + '</td>' +
                '<td style="color:var(--cyan)">' + escapeHtml(c.username) + '</td>' +
                '<td class="mono" style="color:var(--danger)">' + escapeHtml(c.password) + '</td>' +
                '</tr>';
        }).join('');
    }
}

function setBadge(id, isActive) {
    const el = document.getElementById(id);
    el.textContent = isActive ? 'ACTIVE' : 'OFF';
    el.className = 'badge' + (isActive ? ' active' : '');
}

/* ═══════════════ WIFI SCANNER ════════════════════════════════ */
let lastWifiResults = [];

async function startWifiScan() {
    const btn = document.getElementById('btn-wifi-scan');
    btn.disabled = true;
    btn.innerHTML = '<span class="loading"></span> SCANNING...';

    const data = await api('/wifi/scan');

    btn.disabled = false;
    btn.innerHTML = '<span class="btn-icon">&gt;</span> SCAN NETWORKS';

    if (!data || !data.networks) return;

    lastWifiResults = data.networks;
    document.getElementById('wifi-count').textContent = data.networks.length + ' networks found';

    const tbody = document.getElementById('wifi-tbody');

    if (data.networks.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No networks found</td></tr>';
        return;
    }

    /* Sort by signal strength */
    data.networks.sort((a, b) => b.rssi - a.rssi);

    tbody.innerHTML = data.networks.map((net, i) => {
        return '<tr>' +
            '<td>' + (i + 1) + '</td>' +
            '<td style="color:var(--cyan)">' + escapeHtml(net.ssid) + '</td>' +
            '<td>' + net.bssid + '</td>' +
            '<td>' + net.channel + '</td>' +
            '<td>' + net.rssi + ' dBm</td>' +
            '<td>' + signalBarsHTML(net.rssi) + '</td>' +
            '<td>' + net.auth + '</td>' +
            '<td style="white-space:nowrap;">' +
            '<button class="btn-mini" onclick="deauthTarget(\'' + net.bssid + '\',' + net.channel + ')">DEAUTH</button> ' +
            '<button class="btn-mini" style="background:var(--danger);" onclick="autoPwnTarget(\'' + net.bssid + '\',' + net.channel + ')">AUTO-PWN</button>' +
            '</td>' +
            '</tr>';
    }).join('');
}

function deauthTarget(bssid, channel) {
    /* Switch to deauth page and fill in target */
    document.getElementById('deauth-bssid').value = bssid;
    document.getElementById('deauth-channel').value = channel;

    /* Navigate to deauth page */
    navItems.forEach(n => n.classList.remove('active'));
    document.getElementById('nav-deauth').classList.add('active');
    pages.forEach(p => p.classList.remove('active'));
    document.getElementById('page-deauth').classList.add('active');
}

/* ═══════════════ BLE SCANNER ═════════════════════════════════ */
async function startBleScan() {
    const btn = document.getElementById('btn-ble-scan');
    btn.disabled = true;
    btn.innerHTML = '<span class="loading"></span> SCANNING (~5s)...';

    const data = await api('/ble/scan');

    btn.disabled = false;
    btn.innerHTML = '<span class="btn-icon">&gt;</span> SCAN DEVICES';

    if (!data || !data.devices) return;

    document.getElementById('ble-count').textContent = data.devices.length + ' devices found';

    const tbody = document.getElementById('ble-tbody');

    if (data.devices.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No BLE devices found</td></tr>';
        return;
    }

    /* Sort by signal strength */
    data.devices.sort((a, b) => b.rssi - a.rssi);

    tbody.innerHTML = data.devices.map((dev, i) => {
        const nameColor = dev.name !== 'Unknown' ? 'var(--magenta)' : 'var(--text-dim)';
        let typeColor = 'var(--text)';
        if (dev.type === 'Apple') typeColor = '#fff';
        else if (dev.type === 'Google') typeColor = '#34A853';
        else if (dev.type === 'Samsung') typeColor = '#034EA2';
        else if (dev.type === 'Microsoft') typeColor = '#00a4ef';

        return '<tr>' +
            '<td>' + (i + 1) + '</td>' +
            '<td style="color:' + nameColor + '">' + escapeHtml(dev.name) + '</td>' +
            '<td class="mono">' + dev.addr + '</td>' +
            '<td>' + dev.rssi + ' dBm</td>' +
            '<td>' + signalBarsHTML(dev.rssi) + '</td>' +
            '<td style="color:' + typeColor + '; font-weight:bold;">' + dev.type + '</td>' +
            '</tr>';
    }).join('');
}

/* ═══════════════ PACKET MONITOR ══════════════════════════════ */
let packetInterval = null;

async function togglePacketMonitor() {
    const btn = document.getElementById('btn-pkt-toggle');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/packets/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START CAPTURE';
        clearInterval(packetInterval);
        packetInterval = null;
    } else {
        const savePcap = document.getElementById('pkt-save-pcap').checked;
        await api('/packets/start', 'POST', { savePcap: savePcap });
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">&#9632;</span> STOP CAPTURE';
        packetInterval = setInterval(updatePacketStats, 1000);
        updatePacketStats();
    }
}

async function updatePacketStats() {
    const data = await api('/packets/stats');
    if (!data) return;

    document.getElementById('pkt-total').textContent = formatNumber(data.total);
    document.getElementById('pkt-mgmt').textContent = formatNumber(data.mgmt);
    document.getElementById('pkt-data').textContent = formatNumber(data.data);
    document.getElementById('pkt-ctrl').textContent = formatNumber(data.ctrl);

    /* Management details */
    if (data.mgmtDetail) {
        document.getElementById('pkt-beacons').textContent = formatNumber(data.mgmtDetail.beacons);
        document.getElementById('pkt-probe-req').textContent = formatNumber(data.mgmtDetail.probeReq);
        document.getElementById('pkt-probe-resp').textContent = formatNumber(data.mgmtDetail.probeResp);
        document.getElementById('pkt-deauth').textContent = formatNumber(data.mgmtDetail.deauth);
        document.getElementById('pkt-auth').textContent = formatNumber(data.mgmtDetail.auth);
    }

    /* Channel bars */
    if (data.channels) {
        renderChannelBars(data.channels);
    }

    /* Update button state */
    const btn = document.getElementById('btn-pkt-toggle');
    if (data.running && !btn.classList.contains('running')) {
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">&#9632;</span> STOP CAPTURE';
        if (!packetInterval) {
            packetInterval = setInterval(updatePacketStats, 1000);
        }
    }
}

function renderChannelBars(channels) {
    const container = document.getElementById('channel-bars');
    const max = Math.max(...channels, 1);

    container.innerHTML = channels.map((count, i) => {
        const pct = (count / max) * 100;
        const h = Math.max(2, pct * 0.8);
        return '<div class="channel-col">' +
            '<div class="channel-bar" style="height:' + h + 'px"></div>' +
            '<span class="channel-label">' + (i + 1) + '</span>' +
            '</div>';
    }).join('');
}

async function resetPackets() {
    await api('/packets/stop', 'POST');
    const btn = document.getElementById('btn-pkt-toggle');
    btn.classList.remove('running');
    btn.innerHTML = '<span class="btn-icon">&#9655;</span> START CAPTURE';
    clearInterval(packetInterval);
    packetInterval = null;

    document.getElementById('pkt-total').textContent = '0';
    document.getElementById('pkt-mgmt').textContent = '0';
    document.getElementById('pkt-data').textContent = '0';
    document.getElementById('pkt-ctrl').textContent = '0';
    document.getElementById('pkt-beacons').textContent = '0';
    document.getElementById('pkt-probe-resp').textContent = '0';
    document.getElementById('pkt-deauth').textContent = '0';
    document.getElementById('pkt-auth').textContent = '0';
}

/* ═══════════════ PROBE MONITOR ═══════════════════════════════ */
let probesInterval = null;

async function toggleProbeMonitor() {
    const btn = document.getElementById('btn-probes-start');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/probes/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START SNIFFING';
        clearInterval(probesInterval);
        probesInterval = null;
    } else {
        await api('/probes/start', 'POST');
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">&#9632;</span> STOP SNIFFING';
        probesInterval = setInterval(updateProbes, 2000);
        updateProbes();
    }
}

async function updateProbes() {
    const data = await api('/probes/stats');
    if (!data) return;

    const tbody = document.getElementById('probes-tbody');
    if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Listening for probe requests...</td></tr>';
        return;
    }

    /* Sort by age (newest first) */
    data.sort((a, b) => a.age_s - b.age_s);

    tbody.innerHTML = data.map(p => {
        const ssidDisplay = p.ssid ? escapeHtml(p.ssid) : '<span style="color:var(--text-dim)">&lt;Hidden / Broadcast&gt;</span>';
        let ageStr = p.age_s + 's ago';
        if (p.age_s > 60) ageStr = Math.floor(p.age_s / 60) + 'm ago';

        return '<tr>' +
            '<td>' + ageStr + '</td>' +
            '<td class="mono" style="color:var(--cyan)">' + p.mac + '</td>' +
            '<td style="font-weight:bold">' + ssidDisplay + '</td>' +
            '<td>' + p.rssi + ' dBm</td>' +
            '<td>' + signalBarsHTML(p.rssi) + '</td>' +
            '</tr>';
    }).join('');
}

async function clearProbes() {
    await api('/probes/clear', 'POST');
    document.getElementById('probes-tbody').innerHTML = '<tr><td colspan="5" class="empty-state">Log cleared. Listening...</td></tr>';
}

/* ═══════════════ DEAUTHER ════════════════════════════════════ */
let deauthInterval = null;

async function toggleDeauth() {
    const btn = document.getElementById('btn-deauth');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        const result = await api('/deauth/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#9889;</span> START ATTACK';
        document.getElementById('deauth-status-val').textContent = 'IDLE';
        clearInterval(deauthInterval);
        deauthInterval = null;
    } else {
        const bssid = document.getElementById('deauth-bssid').value || 'FF:FF:FF:FF:FF:FF';
        const client_mac = document.getElementById('deauth-client').value || 'FF:FF:FF:FF:FF:FF';
        const channelStr = document.getElementById('deauth-channel').value;
        const channel = channelStr === '' ? 0 : parseInt(channelStr);

        await api('/deauth/start', 'POST', { bssid, client_mac, channel });
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP ATTACK';
        document.getElementById('deauth-status-val').textContent = 'ACTIVE';
        document.getElementById('deauth-status-val').style.color = 'var(--danger)';

        deauthInterval = setInterval(updateDeauthStatus, 500);
    }
}

async function updateDeauthStatus() {
    const data = await api('/deauth/status');
    if (!data) return;

    document.getElementById('deauth-count').textContent = formatNumber(data.framesSent);

    if (!data.running) {
        const btn = document.getElementById('btn-deauth');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#9889;</span> START ATTACK';
        document.getElementById('deauth-status-val').textContent = 'IDLE';
        document.getElementById('deauth-status-val').style.color = '';
        clearInterval(deauthInterval);
        deauthInterval = null;
    }
}

/* ═══════════════ BEACON SPAM ═════════════════════════════════ */
let beaconInterval = null;

async function toggleBeacon() {
    const btn = document.getElementById('btn-beacon');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/beacon/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#9760;</span> START SPAM';
        document.getElementById('beacon-status-val').textContent = 'IDLE';
        clearInterval(beaconInterval);
        beaconInterval = null;
    } else {
        const isRickroll = document.getElementById('beacon-rickroll').checked;
        await api('/beacon/start', 'POST', { rickroll: isRickroll });
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP SPAM';
        document.getElementById('beacon-status-val').textContent = 'ACTIVE';
        document.getElementById('beacon-status-val').style.color = 'var(--danger)';

        beaconInterval = setInterval(updateBeaconStatus, 500);
    }
}

async function updateBeaconStatus() {
    const data = await api('/beacon/status');
    if (!data) return;

    document.getElementById('beacon-count').textContent = formatNumber(data.beaconsSent);

    if (!data.running) {
        const btn = document.getElementById('btn-beacon');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#9760;</span> START SPAM';
        document.getElementById('beacon-status-val').textContent = 'IDLE';
        document.getElementById('beacon-status-val').textContent = 'IDLE';
        document.getElementById('beacon-status-val').style.color = '';
        clearInterval(beaconInterval);
        beaconInterval = null;
    }
}

/* ═══════════════ PMKID CAPTURE ═════════════════════════════════ */
let pmkidInterval = null;

async function togglePmkid() {
    const btn = document.getElementById('btn-pmkid-toggle');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/pmkid/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START SNIFFING';
        clearInterval(pmkidInterval);
        pmkidInterval = null;
    } else {
        const bssid = document.getElementById('pmkid-bssid').value.trim();
        const channel = parseInt(document.getElementById('pmkid-channel').value) || 0;
        const payload = { channel };
        if (bssid) payload.bssid = bssid;
        await api('/pmkid/start', 'POST', payload);
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP SNIFFING';
        pmkidInterval = setInterval(updatePmkidStatus, 2000);
    }
}

async function updatePmkidStatus() {
    const data = await api('/pmkid/status');
    if (!data) return;

    const btn = document.getElementById('btn-pmkid-toggle');
    if (data.running && !btn.classList.contains('running')) {
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP SNIFFING';
        if (!pmkidInterval) pmkidInterval = setInterval(updatePmkidStatus, 2000);
    } else if (!data.running && btn.classList.contains('running')) {
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START SNIFFING';
        clearInterval(pmkidInterval);
        pmkidInterval = null;
    }

    const tbody = document.getElementById('pmkid-tbody');
    if (!data.results || data.results.length === 0) {
        tbody.innerHTML = '<tr><td colspan="2" class="empty-state">Listening for EAPOL frames...</td></tr>';
        return;
    }

    tbody.innerHTML = data.results.map(p => {
        // Hashcat format 16800: PMKID*MAC_AP*MAC_STA*ESSID (ESSID & STA are often optional/dummy in 22000 format)
        // For simplicity, we just output the raw hash to copy/paste
        return '<tr>' +
            '<td class="mono" style="color:var(--cyan)">' + p.bssid + '</td>' +
            '<td class="mono" style="color:var(--danger)">' + p.pmkid + '</td>' +
            '</tr>';
    }).join('');
}

async function clearPmkid() {
    await api('/pmkid/clear', 'POST');
    document.getElementById('pmkid-tbody').innerHTML = '<tr><td colspan="2" class="empty-state">Log cleared.</td></tr>';
}

/* ═══════════════ BAD USB (HID) ═════════════════════════════════ */
let badUsbInterval = null;

async function executeBadUsb() {
    const btn = document.getElementById('btn-badusb');
    if (btn.disabled) {
        alert("BadUSB (HID) is not enabled in this firmware build.\nThe TinyUSB/HID driver is not linked. See the note on this page.");
        return;
    }
    if (btn.classList.contains('running')) return;

    const script = document.getElementById('badusb-script').value;
    if (!script.trim()) {
        alert("Payload script cannot be empty");
        return;
    }

    btn.classList.add('running');
    btn.classList.add('disabled');
    btn.innerHTML = '<span class="btn-icon">...</span> INJECTING';
    document.getElementById('badusb-status').textContent = 'RUNNING';
    document.getElementById('badusb-status').style.color = 'var(--danger)';
    document.getElementById('badusb-progress').style.width = '0%';

    const res = await api('/hid/execute', 'POST', { script: script });

    if (res && res.success) {
        badUsbInterval = setInterval(trackBadUsbProgress, 500);
    } else {
        alert("Failed to start payload execution");
        resetBadUsbUI();
    }
}

async function trackBadUsbProgress() {
    const data = await api('/hid/status');
    if (!data) return;

    document.getElementById('badusb-progress').style.width = data.progress + '%';

    if (!data.running || data.progress >= 100) {
        clearInterval(badUsbInterval);
        badUsbInterval = null;
        setTimeout(() => {
            resetBadUsbUI();
            document.getElementById('badusb-status').textContent = 'COMPLETE';
            document.getElementById('badusb-status').style.color = 'var(--cyan)';
        }, 1000);
    }
}

function resetBadUsbUI() {
    const btn = document.getElementById('btn-badusb');
    btn.classList.remove('running');
    btn.classList.remove('disabled');
    btn.innerHTML = '<span class="btn-icon">&gt;</span> INJECT PAYLOAD';
    document.getElementById('badusb-status').textContent = 'IDLE';
    document.getElementById('badusb-status').style.color = 'var(--text)';
    document.getElementById('badusb-progress').style.width = '0%';
}

/* ═══════════════ BLUETOOTH SPAM ════════════════════════════ */
async function toggleBleSpam() {
    const btn = document.getElementById('btn-blespam');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/blespam/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START SPAM';
        document.getElementById('blespam-status').textContent = 'IDLE';
        document.getElementById('blespam-status').style.color = 'var(--text)';
    } else {
        await api('/blespam/start', 'POST');
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP SPAM';
        document.getElementById('blespam-status').textContent = 'BROADCASTING';
        document.getElementById('blespam-status').style.color = 'var(--danger)';
    }
}

/* ═══════════════ WIFI KARMA ════════════════════════════════════ */

async function toggleKarma() {
    const btn = document.getElementById('btn-karma');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/karma/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> ENGAGE KARMA';
        document.getElementById('karma-status').textContent = 'IDLE';
        document.getElementById('karma-status').style.color = 'var(--text)';
    } else {
        await api('/karma/start', 'POST');
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> ABORT KARMA';
        document.getElementById('karma-status').textContent = 'HUNTING';
        document.getElementById('karma-status').style.color = 'var(--danger)';
    }
}

/* ═══════════════ WIFI JAMMER ════════════════════════════════════ */
let jammerInterval = null;

async function toggleJammer() {
    const btn = document.getElementById('btn-jammer');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/jammer/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#128683;</span> START JAMMER';
        document.getElementById('jammer-status-val').textContent = 'IDLE';
        document.getElementById('jammer-status-val').style.color = '';
        clearInterval(jammerInterval);
        jammerInterval = null;
    } else {
        const mode = parseInt(document.getElementById('jammer-mode').value);
        const dwellMs = parseInt(document.getElementById('jammer-dwell').value);

        await api('/jammer/start', 'POST', { mode, dwellMs });
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP JAMMER';
        document.getElementById('jammer-status-val').textContent = 'ACTIVE';
        document.getElementById('jammer-status-val').style.color = 'var(--danger)';

        jammerInterval = setInterval(updateJammerStatus, 500);
    }
}

async function updateJammerStatus() {
    const data = await api('/jammer/status');
    if (!data) return;

    document.getElementById('jammer-count').textContent = formatNumber(data.framesSent);
    document.getElementById('jammer-ch-val').textContent = data.currentChannel;

    if (!data.running) {
        const btn = document.getElementById('btn-jammer');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#128683;</span> START JAMMER';
        document.getElementById('jammer-status-val').textContent = 'IDLE';
        document.getElementById('jammer-status-val').style.color = '';
        clearInterval(jammerInterval);
        jammerInterval = null;
    }
}

/* ═══════════════ ROGUE AP DETECTOR ═════════════════════════════ */
let rogueApInterval = null;

async function toggleRogueAp() {
    const btn = document.getElementById('btn-rogueap-toggle');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/rogueap/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START DETECTOR';
        clearInterval(rogueApInterval);
        rogueApInterval = null;
    } else {
        await api('/rogueap/scan', 'POST');
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP DETECTOR';
        document.getElementById('rogueap-tbody').innerHTML = '<tr><td colspan="6" class="empty-state">Scanning...</td></tr>';
        
        rogueApInterval = setInterval(updateRogueApResults, 3000);
    }
}

async function updateRogueApResults() {
    const data = await api('/rogueap/results');
    if (!data) return;

    if (!data.running && rogueApInterval) {
        const btn = document.getElementById('btn-rogueap-toggle');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&gt;</span> START DETECTOR';
        clearInterval(rogueApInterval);
        rogueApInterval = null;
    }

    document.getElementById('rogueap-count').textContent = data.count + ' threats found';

    const tbody = document.getElementById('rogueap-tbody');
    if (!data.threats || data.threats.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No threats detected</td></tr>';
        return;
    }

    tbody.innerHTML = data.threats.map(t => {
        let threatColor = 'var(--text-primary)';
        if (t.threat >= 3) threatColor = 'var(--danger)';
        else if (t.threat === 2) threatColor = 'var(--warn)';

        return '<tr>' +
            '<td style="color:' + threatColor + '; font-weight:bold;">Level ' + t.threat + '</td>' +
            '<td style="color:var(--cyan)">' + escapeHtml(t.ssid) + '</td>' +
            '<td class="mono">' + t.bssid + '</td>' +
            '<td>' + t.channel + '</td>' +
            '<td>' + t.rssi + ' dBm</td>' +
            '<td style="font-size:0.9rem;">' + escapeHtml(t.description) + '</td>' +
            '</tr>';
    }).join('');
}

/* ═══════════════ WPS ATTACK ════════════════════════════════════ */
let wpsInterval = null;

async function toggleWps() {
    const btn = document.getElementById('btn-wps');
    const isRunning = btn.classList.contains('running');

    if (isRunning) {
        await api('/wps/stop', 'POST');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#128274;</span> START ATTACK';
        clearInterval(wpsInterval);
        wpsInterval = null;
    } else {
        const bssid = document.getElementById('wps-bssid').value;
        const channel = parseInt(document.getElementById('wps-channel').value);

        if (!bssid || bssid.length < 17) {
            alert("Please enter a valid target BSSID");
            return;
        }

        await api('/wps/start', 'POST', { bssid, channel });
        btn.classList.add('running');
        btn.innerHTML = '<span class="btn-icon">[]</span> STOP ATTACK';
        document.getElementById('wps-success-box').style.display = 'none';
        
        wpsInterval = setInterval(updateWpsStatus, 2000);
    }
}

async function updateWpsStatus() {
    const data = await api('/wps/status');
    if (!data) return;

    document.getElementById('wps-attempts').textContent = data.pinsTried;
    document.getElementById('wps-current-pin').textContent = data.currentPin;

    if (data.success) {
        document.getElementById('wps-success-box').style.display = 'block';
        document.getElementById('wps-cracked-pin').textContent = data.crackedPin;
    }

    if (!data.running) {
        const btn = document.getElementById('btn-wps');
        btn.classList.remove('running');
        btn.innerHTML = '<span class="btn-icon">&#128274;</span> START ATTACK';
        clearInterval(wpsInterval);
        wpsInterval = null;
    }
}

/* ═══════════════ DNS SPOOFING ══════════════════════════════════ */
async function loadDnsRules() {
    const rules = await api('/dns/rules');
    const tbody = document.getElementById('dns-rules-tbody');
    
    if (!rules || rules.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="empty-state">No custom rules defined</td></tr>';
        return;
    }

    tbody.innerHTML = rules.map(r => {
        return '<tr>' +
            '<td style="font-weight:bold">' + escapeHtml(r.domain) + '</td>' +
            '<td class="mono">' + r.targetIp + '</td>' +
            '<td><button class="btn-mini" style="background:var(--danger)" onclick="deleteDnsRule(\'' + r.domain + '\')">DEL</button></td>' +
            '</tr>';
    }).join('');
}

async function addDnsRule() {
    const domain = document.getElementById('dns-new-domain').value;
    const targetIp = document.getElementById('dns-new-ip').value;

    if (!domain || !targetIp) {
        alert("Both domain and target IP are required");
        return;
    }

    await api('/dns/rules', 'POST', { domain, targetIp });
    document.getElementById('dns-new-domain').value = '';
    document.getElementById('dns-new-ip').value = '';
    loadDnsRules();
}

async function deleteDnsRule(domain) {
    if (confirm("Delete rule for " + domain + "?")) {
        await api('/dns/rules/delete', 'POST', { domain });
        loadDnsRules();
    }
}

async function loadDnsLog() {
    const log = await api('/dns/log');
    const tbody = document.getElementById('dns-log-tbody');
    
    if (!log || log.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="empty-state">No queries logged yet</td></tr>';
        return;
    }

    // sort newest first
    log.sort((a,b) => b.timestampMs - a.timestampMs);

    tbody.innerHTML = log.map(l => {
        const spoofStr = l.spoofed ? '<span style="color:var(--danger)">YES</span>' : '<span style="color:var(--text-dim)">NO</span>';
        return '<tr>' +
            '<td style="max-width:150px; overflow:hidden; text-overflow:ellipsis;" title="' + escapeHtml(l.domain) + '">' + escapeHtml(l.domain) + '</td>' +
            '<td class="mono">' + l.sourceIp + '</td>' +
            '<td>' + spoofStr + '</td>' +
            '</tr>';
    }).join('');
}

async function clearDnsLog() {
    await api('/dns/log/clear', 'POST');
    loadDnsLog();
}

/* ═══════════════ CONNECTED CLIENTS ═══════════════════════════ */
async function loadClients() {
    const data = await api('/system/clients');
    if (!data) return;

    const tbody = document.getElementById('clients-tbody');
    if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="2" class="empty-state">No clients connected</td></tr>';
        return;
    }

    tbody.innerHTML = data.map((c, i) => {
        return '<tr>' +
            '<td>' + (i + 1) + '</td>' +
            '<td class="mono" style="color:var(--cyan)">' + c.mac + '</td>' +
            '</tr>';
    }).join('');
}

/* ═══════════════ SETTINGS ════════════════════════════════════ */
async function loadSettings() {
    const data = await api('/settings');
    if (!data) return;

    document.getElementById('set-ssid').value = data.ap_ssid || '';
    document.getElementById('set-pass').value = data.ap_password || '';
    document.getElementById('set-channel').value = data.ap_channel || 1;
    document.getElementById('set-rnd-mac').checked = !!data.auto_randomize_mac;
    document.getElementById('set-evil-portal').checked = !!data.evil_portal_enabled;
    if (data.portal_template) {
        document.getElementById('set-portal-template').value = data.portal_template;
    }
}

async function saveSettings() {
    const payload = {
        ap_ssid: document.getElementById('set-ssid').value,
        ap_password: document.getElementById('set-pass').value,
        ap_channel: parseInt(document.getElementById('set-channel').value),
        auto_randomize_mac: document.getElementById('set-rnd-mac').checked,
        evil_portal_enabled: document.getElementById('set-evil-portal').checked,
        portal_template: document.getElementById('set-portal-template').value
    };

    const res = await api('/settings', 'POST', payload);
    if (res && res.success) {
        alert("Settings saved! Rebooting device to apply changes...");
        rebootSystem(false);
    } else {
        alert("Failed to save settings.");
    }
}

async function powerOffSystem() {
    if (confirm("Power off the ESP32 (enter deep sleep)? You will need to press the BOOT button or reset it to wake up.")) {
        api('/system/poweroff', 'POST');
        document.body.innerHTML = '<div style="display:flex; height:100vh; align-items:center; justify-content:center; flex-direction:column; text-align:center;">' +
            '<h1>POWERING OFF...</h1>' +
            '<p>The device is entering deep sleep.</p></div>';
    }
}

async function randomizeMacNow() {
    if (confirm("Randomizing MAC will drop all connections momentarily. Proceed?")) {
        await api('/system/mac/randomize', 'POST');
        alert("MAC address randomized!");
    }
}

async function rebootSystem(ask = true) {
    if (!ask || confirm("Reboot the ESP32? You will lose connection temporarily.")) {
        api('/system/reboot', 'POST');
        document.body.innerHTML = '<div style="display:flex; height:100vh; align-items:center; justify-content:center; flex-direction:column; text-align:center;">' +
            '<h1 style="color:var(--danger)">REBOOTING...</h1>' +
            '<p>Please wait 10 seconds and reconnect to the WiFi Access Point.</p></div>';
    }
}

/* ─── HTML Escaping ──────────────────────────────────────────── */
function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

/* ─── Global IDS & AutoPwn Check ──────────────────────────────── */
async function checkGlobalStatus() {
    /* IDS Check */
    const idsData = await api('/ids/status');
    const banner = document.getElementById('ids-alert-banner');
    const txt = document.getElementById('ids-alert-text');
    if (idsData && idsData.alert) {
        txt.textContent = idsData.description || "Unknown attack detected.";
        banner.style.display = 'block';
    } else if (idsData && !idsData.alert) {
        banner.style.display = 'none';
    }

    /* Auto-Pwn Check */
    const apData = await api('/autopwn/status');
    if (apData) {
        let stateStr = "IDLE";
        let isAttacking = false;
        if (apData.state === 1) { stateStr = "ATTACKING"; isAttacking = true; }
        else if (apData.state === 2) { stateStr = "WAITING FOR CREDS"; isAttacking = true; }
        else if (apData.state === 3) { stateStr = "DONE"; isAttacking = false; }

        const badge = document.getElementById('dash-autopwn-status');
        if (badge) {
            badge.textContent = stateStr;
            badge.className = isAttacking ? 'badge active' : 'badge';
        }

        const btnStop = document.getElementById('btn-stop-autopwn');
        const txtStatus = document.getElementById('autopwn-status-text');
        if (btnStop && txtStatus) {
            if (isAttacking) {
                btnStop.style.display = 'inline-block';
                txtStatus.style.display = 'inline-block';
                txtStatus.textContent = stateStr;
                txtStatus.className = 'result-count ' + (apData.state === 2 ? 'pulse' : '');
            } else {
                btnStop.style.display = 'none';
                txtStatus.style.display = 'none';
            }
        }
    }
}

async function autoPwnTarget(bssid, channel) {
    if (confirm("Start Auto-Pwn Chain against this target?\nThis will Deauth the AP, clone it, and start an Evil Portal.")) {
        await api('/autopwn/start', 'POST', { bssid: bssid, channel: channel });
        checkGlobalStatus();
    }
}

async function stopAutoPwn() {
    await api('/autopwn/stop', 'POST');
    checkGlobalStatus();
}

/* ─── Initialize channel bars ────────────────────────────────── */
renderChannelBars(new Array(14).fill(0));

/* ─── Start global intervals ────────────────────────────── */
updateDashboard();
checkGlobalStatus();
loadDnsRules(); // Load once at startup
dashboardInterval = setInterval(() => {
    updateDashboard();
    checkGlobalStatus();
    if (document.getElementById('page-dns').classList.contains('active')) {
        loadDnsLog();
    }
}, 3000);

/* ─── Page visibility: pause updates when hidden ─────────────── */
document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
        clearInterval(dashboardInterval);
    } else {
        updateDashboard();
        checkGlobalStatus();
        dashboardInterval = setInterval(() => {
            updateDashboard();
            checkGlobalStatus();
            if (document.getElementById('page-dns').classList.contains('active')) {
                loadDnsLog();
            }
        }, 3000);
    }
});
