// =================================
// NetGuard Dashboard Frontend
// =================================

const FETCH_TIMEOUT_MS = 4000;
const FAST_POLL_MS = 2000;
const TOPOLOGY_POLL_MS = 5000;
const MAX_TRAFFIC_POINTS = 15;

// Load saved config once; do not overwrite user edits while polling.
let mitigationControlsInitialized = false;

// Prevent overlapping polls
const inFlight = {
    attack: false,
    links: false,
    features: false,
    traffic: false,
    round: false,
    topology: false
};

// Traffic chart state (only populated from actual API responses)
let trafficHistory = [];
let trafficLabels = [];
let trafficUnit = "Mbps";
let trafficMessage = "Loading traffic data...";
let trafficIsError = false;

let fastPollTimer = null;
let topologyPollTimer = null;


// =================================
// Helper Utilities
// =================================

async function fetchJsonWithTimeout(url, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

    try {
        const response = await fetch(url, {
            ...options,
            signal: controller.signal
        });

        let payload = null;
        try {
            payload = await response.json();
        } catch (parseError) {
            throw new Error(`Invalid JSON response from ${url}`);
        }

        if (!response.ok) {
            const msg = payload && typeof payload === "object" && payload.message
                ? payload.message
                : `HTTP ${response.status}`;
            throw new Error(msg);
        }

        return payload;
    } finally {
        clearTimeout(timer);
    }
}

function setText(id, value, className) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = value;
    if (className !== undefined) {
        el.className = className;
    }
}

function renderTableMessage(tbodyId, colSpan, message, isError = false) {
    const tbody = document.getElementById(tbodyId);
    if (!tbody) return;
    tbody.innerHTML = "";

    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = colSpan;
    cell.className = isError ? "table-message error" : "table-message";
    cell.textContent = message;

    row.appendChild(cell);
    tbody.appendChild(row);
}

function formatTimestamp(raw) {
    if (raw === undefined || raw === null || raw === "") {
        return "N/A";
    }
    if (typeof raw === "number" && Number.isFinite(raw)) {
        const ms = raw < 1e12 ? raw * 1000 : raw;
        const d = new Date(ms);
        return Number.isNaN(d.getTime()) ? "N/A" : d.toLocaleTimeString();
    }
    if (typeof raw === "string") {
        const d = new Date(raw);
        if (!Number.isNaN(d.getTime())) {
            return d.toLocaleTimeString();
        }
        return raw;
    }
    return "N/A";
}

function formatNumber(value, decimals = 2) {
    if (value === undefined || value === null || value === "") return "N/A";
    const num = Number(value);
    if (!Number.isFinite(num)) return "N/A";
    return num.toFixed(decimals);
}

function setControllerStatus(state, message) {
    const statusText = document.getElementById("controller-status-text");
    const statusDot = document.getElementById("controller-status-dot");
    const statusBadge = document.getElementById("controller-status-badge");

    if (statusText) {
        statusText.textContent = message || (state === "online" ? "Controller Online" : "Controller Offline");
    }
    if (statusDot) {
        statusDot.classList.remove("loading", "offline");
        if (state === "loading") statusDot.classList.add("loading");
        if (state === "offline") statusDot.classList.add("offline");
        statusDot.setAttribute("aria-label", statusText ? statusText.textContent : state);
    }
    if (statusBadge) {
        statusBadge.classList.remove("online", "offline");
        if (state === "online") statusBadge.classList.add("online");
        if (state === "offline") statusBadge.classList.add("offline");
    }
}


// =================================
// 1. Attack Data, Overview & Mitigation
// =================================

async function fetchAttackData() {
    if (inFlight.attack) return;
    inFlight.attack = true;

    try {
        const data = await fetchJsonWithTimeout("/api/attack");

        if (!data || typeof data !== "object" || Array.isArray(data)) {
            throw new Error("Unexpected /api/attack response format");
        }

        if (data.success === false) {
            throw new Error(data.message || "Controller reported an error");
        }

        setControllerStatus("online", "Controller Online");
        updateOverview(data);
        updateBlockedSources(data);

        if (!mitigationControlsInitialized) {
            syncMitigationControls(data);
            mitigationControlsInitialized = true;
        }
    } catch (error) {
        console.error("Controller API Error:", error);
        setControllerStatus("offline", "Controller Offline");
        resetOverviewOnError(error.message);
        renderTableMessage("blocked-table", 3, `Failed to load mitigation data: ${error.message}`, true);
        setText("blocked-updated", "Last updated: Error");
    } finally {
        inFlight.attack = false;
    }
}

function resetOverviewOnError(reason) {
    setText("network-status", "Unavailable", "text-danger");
    setText("network-status-meta", reason || "API request failed");
    setText("active-attacks", "N/A", "");
    setText("blocked-count", "N/A", "");
    setText("detection-status", "Unknown", "");
    setText("mitigation-status", "Unknown", "");
}

function updateOverview(data) {
    const attackObj = data.attack && typeof data.attack === "object" ? data.attack : null;
    const hasAttackFlag = attackObj && typeof attackObj.active === "boolean";

    if (hasAttackFlag) {
        const confidenceVal = Number(attackObj.confidence);
        const confidenceText = Number.isFinite(confidenceVal)
            ? ` (${(confidenceVal <= 1 ? confidenceVal * 100 : confidenceVal).toFixed(0)}%)`
            : "";

        if (attackObj.active) {
            setText("network-status", `Under Attack${confidenceText}`, "text-danger");
            setText("active-attacks", "1", "text-danger");
        } else {
            setText("network-status", "Normal", "text-success");
            setText("active-attacks", "0", "text-success");
        }
    } else {
        setText("network-status", "Unknown", "text-warning");
        setText("active-attacks", "N/A", "");
    }

    const updatedRaw = data.timestamp ?? data.last_updated ?? (attackObj ? attackObj.timestamp : null);
    setText(
        "network-status-meta",
        updatedRaw ? `Updated: ${formatTimestamp(updatedRaw)}` : "From /api/attack"
    );

    const blockedSources = extractBlockedSources(data);
    setText("blocked-count", blockedSources === null ? "N/A" : String(blockedSources.length), "");

    if (typeof data.detection_enabled === "boolean") {
        setText(
            "detection-status",
            data.detection_enabled ? "Enabled" : "Disabled",
            data.detection_enabled ? "text-success" : "text-warning"
        );
    } else {
        setText("detection-status", "Unknown", "");
    }

    if (typeof data.mitigation_enabled === "boolean") {
        setText(
            "mitigation-status",
            data.mitigation_enabled ? "Enabled" : "Disabled",
            data.mitigation_enabled ? "text-success" : "text-warning"
        );
    } else {
        setText("mitigation-status", "Unknown", "");
    }
}

function extractBlockedSources(data) {
    if (Array.isArray(data.blocked_sources)) return data.blocked_sources;
    if (Array.isArray(data.mitigated_sources)) return data.mitigated_sources;
    return null;
}

function syncMitigationControls(data) {
    const detectionToggle = document.getElementById("detection-toggle");
    const mitigationToggle = document.getElementById("mitigation-toggle");
    const mitigationMode = document.getElementById("mitigation-mode");
    const rateLimitInput = document.getElementById("rate-limit");
    const rateLimitContainer = document.getElementById("rate-limit-container");
    const configMessage = document.getElementById("config-message");

    if (detectionToggle && typeof data.detection_enabled === "boolean") {
        detectionToggle.checked = data.detection_enabled;
    }
    if (mitigationToggle && typeof data.mitigation_enabled === "boolean") {
        mitigationToggle.checked = data.mitigation_enabled;
    }

    const mode = data.mitigation_mode ||
        (Number(data.rate_limit_pps) > 0 ? "rate_limit" : "drop");

    if (mitigationMode && (mode === "drop" || mode === "rate_limit")) {
        mitigationMode.value = mode;
    }
    if (rateLimitInput && Number(data.rate_limit_pps) > 0) {
        rateLimitInput.value = data.rate_limit_pps;
    }
    if (rateLimitContainer) {
        rateLimitContainer.style.display = mode === "rate_limit" ? "block" : "none";
    }
    if (configMessage) {
        configMessage.textContent = "Synced with current controller configuration.";
        configMessage.className = "config-message";
    }
}

function updateBlockedSources(data) {
    const table = document.getElementById("blocked-table");
    if (!table) return;

    const sources = extractBlockedSources(data);
    const updatedRaw = data.timestamp ?? data.last_updated;
    setText("blocked-updated", `Last updated: ${formatTimestamp(updatedRaw)}`);

    if (sources === null) {
        renderTableMessage("blocked-table", 3, "Backend did not provide a blocked_sources list.", false);
        return;
    }

    if (sources.length === 0) {
        renderTableMessage("blocked-table", 3, "No sources are currently mitigated.", false);
        return;
    }

    table.innerHTML = "";

    sources.forEach(entry => {
        const row = document.createElement("tr");

        let ip = "N/A";
        let action = "N/A";
        let status = "N/A";

        if (typeof entry === "string") {
            ip = entry;
            if (typeof data.mitigation_mode === "string") {
                action = data.mitigation_mode === "rate_limit" ? "Meter" : "Drop";
            }
            status = "Blocked";
        } else if (entry && typeof entry === "object") {
            ip = entry.ip ?? entry.src ?? entry.source_ip ?? "N/A";
            action = entry.action ?? entry.mode ?? "N/A";
            status = entry.status ?? "N/A";
        }

        const ipCell = document.createElement("td");
        ipCell.textContent = String(ip);

        const actionCell = document.createElement("td");
        actionCell.textContent = String(action);

        const statusCell = document.createElement("td");
        statusCell.textContent = String(status);

        row.append(ipCell, actionCell, statusCell);
        table.appendChild(row);
    });
}


// =================================
// 2. Network Links
// =================================

function normalizeLinksArray(payload) {
    if (Array.isArray(payload)) return payload;
    if (payload && typeof payload === "object" && Array.isArray(payload.links)) {
        return payload.links;
    }
    return null;
}

function updateNetworkLinks(linksPayload) {
    const table = document.getElementById("links-table");
    if (!table) return;

    const links = normalizeLinksArray(linksPayload);

    if (links === null) {
        renderTableMessage("links-table", 4, "Malformed response from /api/links.", true);
        return;
    }

    if (links.length === 0) {
        renderTableMessage("links-table", 4, "No network links available.", false);
        return;
    }

    table.innerHTML = "";

    links.forEach(link => {
        if (!link || typeof link !== "object") return;

        const row = document.createElement("tr");

        const sourceValue = link.src ?? link.src_switch ?? link.source ?? "N/A";
        const destValue = link.dst ?? link.dst_switch ?? link.destination ?? "N/A";
        const statusValue = link.status ?? link.state ?? "Up";

        const sourceCell = document.createElement("td");
        sourceCell.textContent = String(sourceValue);

        const destinationCell = document.createElement("td");
        destinationCell.textContent = String(destValue);

        const statusCell = document.createElement("td");
        statusCell.textContent = String(statusValue);
        const statusLower = String(statusValue).toLowerCase();
        if (statusLower === "up" || statusLower === "active") {
            statusCell.className = "status-active";
        } else if (statusLower === "down" || statusLower === "inactive") {
            statusCell.className = "status-idle";
        }

        const utilizationCell = document.createElement("td");
        if (link.utilization === undefined || link.utilization === null || link.utilization === "") {
            utilizationCell.textContent = "N/A";
        } else {
            const rawUtil = Number(link.utilization);
            if (Number.isFinite(rawUtil)) {
                const percentage = rawUtil >= 0 && rawUtil <= 1 ? rawUtil * 100 : rawUtil;
                utilizationCell.textContent = `${percentage.toFixed(2)}%`;
            } else {
                utilizationCell.textContent = "N/A";
            }
        }

        row.append(sourceCell, destinationCell, statusCell, utilizationCell);
        table.appendChild(row);
    });

    if (table.children.length === 0) {
        renderTableMessage("links-table", 4, "No valid network link entries returned.", false);
    }
}

async function fetchLinksData() {
    if (inFlight.links) return;
    inFlight.links = true;

    try {
        const data = await fetchJsonWithTimeout("/api/links");
        if (data && typeof data === "object" && !Array.isArray(data) && data.success === false) {
            throw new Error(data.message || "Controller returned link error");
        }
        updateNetworkLinks(data);
        setText("links-updated", `Last updated: ${new Date().toLocaleTimeString()}`);
    } catch (error) {
        console.error("Links API Error:", error);
        renderTableMessage("links-table", 4, `Failed to load links: ${error.message}`, true);
        setText("links-updated", "Last updated: Error");
    } finally {
        inFlight.links = false;
    }
}


// =================================
// 3. DDoS Detection / Feature Monitoring
// =================================

async function fetchFeaturesData() {
    if (inFlight.features) return;
    inFlight.features = true;

    try {
        const data = await fetchJsonWithTimeout("/api/features");
        if (data && typeof data === "object" && !Array.isArray(data) && data.success === false) {
            throw new Error(data.message || "Controller returned features error");
        }
        updateFeatures(data);
    } catch (error) {
        console.error("Features API Error:", error);
        renderTableMessage("features-table", 9, `Failed to load features: ${error.message}`, true);
        setText("features-updated", "Last updated: Error");
    } finally {
        inFlight.features = false;
    }
}

function updateFeatures(payload) {
    const table = document.getElementById("features-table");
    if (!table) return;

    if (!payload || typeof payload !== "object") {
        renderTableMessage("features-table", 9, "No feature data available yet.", false);
        setText("features-updated", "Last updated: N/A");
        return;
    }

    const entries = Array.isArray(payload)
        ? payload.map(item => [item && typeof item === "object" ? (item.ip ?? item.host ?? item.src ?? "N/A") : "N/A", item])
        : Object.entries(payload);

    if (entries.length === 0) {
        renderTableMessage("features-table", 9, "No feature data available yet.", false);
        setText("features-updated", "Last updated: N/A");
        return;
    }

    const featureKeys = [
        { key: "packet_rate", decimals: 2 },
        { key: "byte_rate", decimals: 2 },
        { key: "flow_count", decimals: 0 },
        { key: "packets_per_flow", decimals: 2 },
        { key: "src_ip_entropy", decimals: 2 },
        { key: "paired_flow_ratio", decimals: 2 }
    ];

    const VICTIM_IP = "10.0.0.100";

    entries.sort(([a], [b]) => {
        const aIsVictim = String(a) === VICTIM_IP;
        const bIsVictim = String(b) === VICTIM_IP;
        if (aIsVictim !== bIsVictim) return aIsVictim ? -1 : 1;
        return String(a).localeCompare(String(b), undefined, { numeric: true });
    });

    table.innerHTML = "";
    let latestUpdate = null;

    entries.forEach(([hostKey, metrics]) => {
        if (!metrics || typeof metrics !== "object") return;

        const row = document.createElement("tr");
        const isStale = Boolean(metrics.stale);

        const hostCell = document.createElement("td");
        const hostStr = String(hostKey || "N/A");
        hostCell.textContent = hostStr === VICTIM_IP ? `${hostStr} (Victim)` : hostStr;
        row.appendChild(hostCell);

        featureKeys.forEach(({ key, decimals }) => {
            const cell = document.createElement("td");
            cell.textContent = isStale ? "Stale" : formatNumber(metrics[key], decimals);
            row.appendChild(cell);
        });

        const statusCell = document.createElement("td");
        const statusValue = metrics.prediction ?? metrics.status ?? null;
        if (isStale) {
            statusCell.textContent = "Stale";
            statusCell.className = "status-stale";
        } else if (statusValue === null || statusValue === undefined || statusValue === "") {
            statusCell.textContent = "N/A";
            statusCell.className = "status-unknown";
        } else {
            statusCell.textContent = String(statusValue);
            const s = String(statusValue).toLowerCase();
            if (s === "attack" || s === "ddos" || s === "malicious") {
                statusCell.className = "status-attack";
            } else if (s === "active" || s === "normal" || s === "benign") {
                statusCell.className = "status-active";
            } else if (s === "idle") {
                statusCell.className = "status-idle";
            } else {
                statusCell.className = "status-unknown";
            }
        }
        row.appendChild(statusCell);

        const updatedVal = metrics.last_updated ?? metrics.timestamp ?? null;
        const updatedCell = document.createElement("td");
        if (updatedVal !== null && updatedVal !== undefined && updatedVal !== "") {
            updatedCell.textContent = formatTimestamp(updatedVal);
            latestUpdate = updatedVal;
        } else if (metrics.age_sec !== undefined && Number.isFinite(Number(metrics.age_sec))) {
            updatedCell.textContent = `${Number(metrics.age_sec).toFixed(1)}s ago`;
        } else {
            updatedCell.textContent = "N/A";
        }
        row.appendChild(updatedCell);

        table.appendChild(row);
    });

    if (table.children.length === 0) {
        renderTableMessage("features-table", 9, "No valid feature entries returned.", false);
        setText("features-updated", "Last updated: N/A");
    } else {
        setText(
            "features-updated",
            latestUpdate !== null ? `Last updated: ${formatTimestamp(latestUpdate)}` : "Last updated: N/A"
        );
    }
}


// =================================
// 4. Flow / Traffic Monitoring & Round Info
// =================================

function extractTrafficMetric(flowsPayload) {
    const flows = Array.isArray(flowsPayload)
        ? flowsPayload
        : (flowsPayload && typeof flowsPayload === "object" && Array.isArray(flowsPayload.flows)
            ? flowsPayload.flows
            : null);

    if (flows === null) return { error: "Unexpected /api/flows response format" };
    if (flows.length === 0) return { empty: true };

    // Prefer explicit backend unit fields without mixing bits and bytes
    const unitCandidates = [
        { key: "Mbps", unit: "Mbps" },
        { key: "Kbps", unit: "Kbps" },
        { key: "bps", unit: "bps" },
        { key: "MB/s", unit: "MB/s" },
        { key: "KB/s", unit: "KB/s" },
        { key: "B/s", unit: "B/s" },
        { key: "byte_rate", unit: "B/s" }
    ];

    for (const candidate of unitCandidates) {
        const numericValues = flows
            .map(flow => (flow && typeof flow === "object" ? Number(flow[candidate.key]) : NaN))
            .filter(v => Number.isFinite(v));

        if (numericValues.length > 0) {
            const total = numericValues.reduce((sum, v) => sum + v, 0);
            return { value: total, unit: candidate.unit, count: flows.length };
        }
    }

    return { error: "Flows returned without a recognized rate field" };
}

async function fetchTrafficData() {
    if (inFlight.traffic) return;
    inFlight.traffic = true;

    try {
        const data = await fetchJsonWithTimeout("/api/flows");
        if (data && typeof data === "object" && !Array.isArray(data) && data.success === false) {
            throw new Error(data.message || "Controller returned flows error");
        }

        const result = extractTrafficMetric(data);

        if (result.error) {
            trafficIsError = true;
            trafficMessage = result.error;
            setText("traffic-status", result.error, "section-status error");
            setText("traffic-meta", "From /api/flows");
            drawTrafficChart();
            return;
        }

        if (result.empty) {
            trafficIsError = false;
            trafficMessage = "No active flow records returned by /api/flows.";
            trafficHistory.push(0);
            trafficLabels.push(new Date().toLocaleTimeString());

            if (trafficHistory.length > MAX_TRAFFIC_POINTS) {
                trafficHistory.shift();
                trafficLabels.shift();
            }

            setText("traffic-status", trafficMessage, "section-status");
            setText("traffic-meta", "0 flows reported");
            drawTrafficChart();
            return;
        }

        // Reset history if the unit reported by the backend changed
        if (trafficUnit !== result.unit) {
            trafficHistory = [];
            trafficLabels = [];
            trafficUnit = result.unit;
        }

        trafficIsError = false;
        trafficMessage = "";
        trafficHistory.push(result.value);
        trafficLabels.push(new Date().toLocaleTimeString());

        if (trafficHistory.length > MAX_TRAFFIC_POINTS) {
            trafficHistory.shift();
            trafficLabels.shift();
        }

        const displayDecimals = result.value > 0 && result.value < 0.1 ? 4 : 2;
        setText(
            "traffic-meta",
            `Total: ${result.value.toFixed(displayDecimals)} ${result.unit} (${result.count} flow${result.count === 1 ? "" : "s"})`
        );
        setText("traffic-status", `Unit: ${result.unit} (from /api/flows)`, "section-status");
        drawTrafficChart();
    } catch (error) {
        console.error("Traffic API Error:", error);
        trafficIsError = true;
        trafficMessage = `Failed to load traffic: ${error.message}`;
        setText("traffic-status", trafficMessage, "section-status error");
        drawTrafficChart();
    } finally {
        inFlight.traffic = false;
    }
}

async function fetchRoundData() {
    if (inFlight.round) return;
    inFlight.round = true;

    try {
        const data = await fetchJsonWithTimeout("/api/round");
        if (!data || typeof data !== "object" || data.success === false) {
            setText("round-info", "Round: N/A");
            return;
        }
        const roundVal = data.round ?? data.current_round ?? data.id ?? null;
        setText("round-info", roundVal !== null ? `Round: ${roundVal}` : "Round: N/A");
    } catch (error) {
        setText("round-info", "Round: N/A");
    } finally {
        inFlight.round = false;
    }
}

function drawTrafficChart() {
    const canvas = document.getElementById("trafficCanvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.floor(rect.width * dpr);
    canvas.height = Math.floor(rect.height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const width = rect.width;
    const height = rect.height;
    const padLeft = 60;
    const padRight = 20;
    const padTop = 20;
    const padBottom = 34;

    ctx.clearRect(0, 0, width, height);

    if (trafficHistory.length === 0) {
        ctx.fillStyle = trafficIsError ? "#f87171" : "#8b9895";
        ctx.font = "14px Arial";
        ctx.textAlign = "center";
        ctx.fillText(
            trafficMessage || "No traffic data available",
            width / 2,
            height / 2
        );
        return;
    }

    const chartWidth = width - padLeft - padRight;
    const chartHeight = height - padTop - padBottom;
    const maxObserved = Math.max(...trafficHistory, 0);
    const maxValue = maxObserved > 0 ? maxObserved * 1.2 : 1.0;

    // Grid lines & Y-axis labels
    ctx.strokeStyle = "#262d31";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#8b9895";
    ctx.font = "11px Arial";
    ctx.textAlign = "right";

    const decimals = maxValue < 0.1 ? 4 : maxValue < 1 ? 3 : 1;

    for (let i = 0; i <= 4; i++) {
        const y = padTop + (chartHeight / 4) * i;
        const val = maxValue * (1 - i / 4);

        ctx.beginPath();
        ctx.moveTo(padLeft, y);
        ctx.lineTo(width - padRight, y);
        ctx.stroke();

        ctx.fillText(val.toFixed(decimals), padLeft - 8, y + 4);
    }

    // Unit label
    ctx.textAlign = "left";
    ctx.fillStyle = "#cbd5d1";
    ctx.fillText(trafficUnit, padLeft, 12);

    // Line
    ctx.beginPath();
    trafficHistory.forEach((value, index) => {
        const x = padLeft + (chartWidth / Math.max(trafficHistory.length - 1, 1)) * index;
        const y = padTop + chartHeight - (value / maxValue) * chartHeight;
        if (index === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#10b981";
    ctx.lineWidth = 2.5;
    ctx.stroke();

    // Points
    trafficHistory.forEach((value, index) => {
        const x = padLeft + (chartWidth / Math.max(trafficHistory.length - 1, 1)) * index;
        const y = padTop + chartHeight - (value / maxValue) * chartHeight;
        ctx.beginPath();
        ctx.arc(x, y, 3.5, 0, Math.PI * 2);
        ctx.fillStyle = "#10b981";
        ctx.fill();
    });

    // X-axis labels
    ctx.fillStyle = "#8b9895";
    ctx.font = "10px Arial";
    ctx.textAlign = "center";
    const step = trafficLabels.length > 6 ? 2 : 1;
    trafficLabels.forEach((label, index) => {
        if (index % step !== 0 && index !== trafficLabels.length - 1) return;
        const x = padLeft + (chartWidth / Math.max(trafficLabels.length - 1, 1)) * index;
        ctx.fillText(label, x, height - 10);
    });
}


// =================================
// 5. Network Topology Visualization
// =================================

function normalizeSwitchId(sw) {
    if (sw && typeof sw === "object") {
        return String(sw.id ?? sw.dpid ?? sw.name ?? "").toUpperCase();
    }
    return String(sw ?? "").toUpperCase();
}

async function fetchTopologyData() {
    if (inFlight.topology) return;
    inFlight.topology = true;

    try {
        const [topologyResult, linksResult] = await Promise.allSettled([
            fetchJsonWithTimeout("/api/topology"),
            fetchJsonWithTimeout("/api/links")
        ]);

        if (topologyResult.status !== "fulfilled") {
            throw topologyResult.reason || new Error("Failed to fetch /api/topology");
        }

        const topology = topologyResult.value;
        if (!topology || typeof topology !== "object" || Array.isArray(topology)) {
            throw new Error("Unexpected /api/topology response format");
        }
        if (topology.success === false) {
            throw new Error(topology.message || "Controller returned topology error");
        }

        const switches = Array.isArray(topology.switches) ? topology.switches : [];
        const hosts = Array.isArray(topology.hosts) ? topology.hosts : [];

        let links = Array.isArray(topology.links) ? topology.links : [];
        if (links.length === 0 && linksResult.status === "fulfilled") {
            links = normalizeLinksArray(linksResult.value) || [];
        }

        drawTopology({ switches, hosts, links });
        setText("topology-updated", `Last updated: ${new Date().toLocaleTimeString()}`);

        if (switches.length === 0 && hosts.length === 0) {
            setText("topology-status", "No switches or hosts reported by /api/topology.", "section-status");
        } else {
            setText(
                "topology-status",
                `Switches: ${switches.length}, Hosts: ${hosts.length}, Links: ${links.length}`,
                "section-status"
            );
        }
    } catch (error) {
        console.error("Topology API Error:", error);
        renderTopologyMessage(`Failed to load topology: ${error.message}`);
        setText("topology-status", `Failed to load topology: ${error.message}`, "section-status error");
        setText("topology-updated", "Last updated: Error");
    } finally {
        inFlight.topology = false;
    }
}

function renderTopologyMessage(message) {
    const svg = document.getElementById("topologyCanvas");
    if (!svg) return;
    const NS = "http://www.w3.org/2000/svg";
    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 900 420");

    const text = document.createElementNS(NS, "text");
    text.setAttribute("x", "450");
    text.setAttribute("y", "210");
    text.setAttribute("class", "topology-empty-text");
    text.textContent = message;
    svg.appendChild(text);
}

function drawTopology(data) {
    const svg = document.getElementById("topologyCanvas");
    if (!svg) return;
    const NS = "http://www.w3.org/2000/svg";

    const switches = Array.isArray(data.switches) ? data.switches : [];
    const hosts = Array.isArray(data.hosts) ? data.hosts : [];
    const links = Array.isArray(data.links) ? data.links : [];

    if (switches.length === 0 && hosts.length === 0) {
        renderTopologyMessage("No topology data available from /api/topology.");
        return;
    }

    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 900 420");

    const switchIds = switches.map(normalizeSwitchId).filter(Boolean);
    const uniqueSwitchIds = [...new Set(switchIds)];
    const positions = {};

    const default4Positions = {
        S1: { x: 450, y: 290 },
        S2: { x: 450, y: 130 },
        S3: { x: 180, y: 290 },
        S4: { x: 720, y: 290 }
    };

    if (uniqueSwitchIds.length <= 4 && uniqueSwitchIds.every(id => default4Positions[id])) {
        uniqueSwitchIds.forEach(id => {
            positions[id] = default4Positions[id];
        });
    } else {
        const cols = Math.min(Math.max(Math.ceil(Math.sqrt(uniqueSwitchIds.length)), 1), 4);
        const rows = Math.ceil(uniqueSwitchIds.length / cols);
        const xStep = cols === 1 ? 0 : 620 / (cols - 1);
        const yStep = rows === 1 ? 0 : 180 / (rows - 1);

        uniqueSwitchIds.forEach((id, index) => {
            const col = index % cols;
            const row = Math.floor(index / cols);
            positions[id] = {
                x: cols === 1 ? 450 : 140 + col * xStep,
                y: rows === 1 ? 210 : 120 + row * yStep
            };
        });
    }

    function createElement(tag, attributes) {
        const el = document.createElementNS(NS, tag);
        Object.entries(attributes).forEach(([k, v]) => el.setAttribute(k, v));
        svg.appendChild(el);
        return el;
    }

    // Draw switch-to-switch links from API data only
    links.forEach(link => {
        if (!link || typeof link !== "object") return;
        const srcPos = positions[normalizeSwitchId(link.src ?? link.src_switch)];
        const dstPos = positions[normalizeSwitchId(link.dst ?? link.dst_switch)];
        if (!srcPos || !dstPos) return;

        createElement("line", {
            x1: srcPos.x,
            y1: srcPos.y,
            x2: dstPos.x,
            y2: dstPos.y,
            class: "topology-link"
        });
    });

    // Group hosts by connected switch
    const hostsBySwitch = {};
    hosts.forEach(host => {
        if (!host || typeof host !== "object") return;
        const swId = normalizeSwitchId(host.switch ?? host.dpid);
        if (!swId || !positions[swId]) return;
        if (!hostsBySwitch[swId]) hostsBySwitch[swId] = [];
        hostsBySwitch[swId].push(host);
    });

    // Draw hosts
    Object.entries(hostsBySwitch).forEach(([swId, swHosts]) => {
        const swPos = positions[swId];
        swHosts.forEach((host, index) => {
            const offset = (index - (swHosts.length - 1) / 2) * 60;
            const hostX = Math.max(40, Math.min(860, swPos.x + offset));
            const hostY = swPos.y <= 210 ? swPos.y - 78 : swPos.y + 78;

            createElement("line", {
                x1: swPos.x,
                y1: swPos.y,
                x2: hostX,
                y2: hostY,
                class: "topology-link"
            });

            createElement("circle", {
                cx: hostX,
                cy: hostY,
                r: 17,
                class: "topology-host"
            });

            const ipLabel = createElement("text", {
                x: hostX,
                y: hostY + 32,
                class: "topology-ip"
            });
            ipLabel.textContent = host.ip ? String(host.ip) : "";
        });
    });

    // Draw switches
    uniqueSwitchIds.forEach(id => {
        const pos = positions[id];
        if (!pos) return;

        createElement("rect", {
            x: pos.x - 36,
            y: pos.y - 20,
            width: 72,
            height: 40,
            rx: 7,
            class: "topology-switch"
        });

        const label = createElement("text", {
            x: pos.x,
            y: pos.y + 5,
            class: "topology-text"
        });
        label.textContent = id;
    });
}


// =================================
// 6. Mitigation Configuration UI
// =================================

function initConfigurationControls() {
    const mitigationModeEl = document.getElementById("mitigation-mode");
    const rateLimitContainer = document.getElementById("rate-limit-container");

    if (mitigationModeEl && rateLimitContainer) {
        const syncRateLimitVisibility = () => {
            rateLimitContainer.style.display =
                mitigationModeEl.value === "rate_limit" ? "block" : "none";
        };
        mitigationModeEl.addEventListener("change", syncRateLimitVisibility);
        syncRateLimitVisibility();
    }

    const applyConfigButton = document.getElementById("apply-config");
    const configMessage = document.getElementById("config-message");

    if (!applyConfigButton || !configMessage) return;

    applyConfigButton.addEventListener("click", async () => {
        const detectionEl = document.getElementById("detection-toggle");
        const mitigationEl = document.getElementById("mitigation-toggle");
        const modeEl = document.getElementById("mitigation-mode");
        const rateLimitEl = document.getElementById("rate-limit");

        if (!detectionEl || !mitigationEl || !modeEl || !rateLimitEl) return;

        const detectionEnabled = detectionEl.checked;
        const mitigationEnabled = mitigationEl.checked;
        const mode = modeEl.value;
        const rateLimitPps = Number(rateLimitEl.value);

        if (mode === "rate_limit" && (!Number.isInteger(rateLimitPps) || rateLimitPps < 1)) {
            configMessage.textContent = "Enter a valid positive integer PPS value.";
            configMessage.className = "config-message error";
            return;
        }

        const configPayload = {
            detection_enabled: detectionEnabled,
            mitigation_enabled: mitigationEnabled,
            mitigation_mode: mode,
            rate_limit_pps: mode === "drop" ? 0 : rateLimitPps
        };

        configMessage.textContent = "Applying configuration...";
        configMessage.className = "config-message";
        applyConfigButton.disabled = true;

        try {
            const result = await fetchJsonWithTimeout("/api/config", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(configPayload)
            });

            if (!result || result.success !== true) {
                throw new Error((result && result.message) || "Configuration failed");
            }

            configMessage.textContent = result.message || "Configuration applied successfully.";
            configMessage.className = "config-message success";
            fetchAttackData();
        } catch (error) {
            configMessage.textContent = `Error: ${error.message}`;
            configMessage.className = "config-message error";
        } finally {
            applyConfigButton.disabled = false;
        }
    });
}


// =================================
// 7. Polling Lifecycle Management
// =================================

function pollFast() {
    if (document.hidden) return;
    fetchAttackData();
    fetchLinksData();
    fetchFeaturesData();
    fetchTrafficData();
    fetchRoundData();
}

function pollTopology() {
    if (document.hidden) return;
    fetchTopologyData();
}

function startPolling() {
    stopPolling();
    pollFast();
    pollTopology();
    fastPollTimer = setInterval(pollFast, FAST_POLL_MS);
    topologyPollTimer = setInterval(pollTopology, TOPOLOGY_POLL_MS);
}

function stopPolling() {
    if (fastPollTimer !== null) {
        clearInterval(fastPollTimer);
        fastPollTimer = null;
    }
    if (topologyPollTimer !== null) {
        clearInterval(topologyPollTimer);
        topologyPollTimer = null;
    }
}

document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
        stopPolling();
    } else {
        startPolling();
    }
});

window.addEventListener("resize", drawTrafficChart);

initConfigurationControls();
startPolling();