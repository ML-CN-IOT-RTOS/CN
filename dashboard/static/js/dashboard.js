// =================================
// 1. Fetch Attack Data from Flask
// =================================

// Load the saved configuration once. Do not overwrite user edits during polling.
let mitigationControlsInitialized = false;

async function fetchAttackData() {

    try {

        const response = await fetch("/api/attack");

        if (!response.ok) {
            throw new Error("Failed to fetch attack data");
        }

        const data = await response.json();
        if (!data || typeof data.attack !== "object") {
            throw new Error("Controller returned an unexpected attack response");
        }

        setControllerStatus(true);
        updateOverview(data);

        updateBlockedSources(data);

        if (!mitigationControlsInitialized) {
            syncMitigationControls(data);
            mitigationControlsInitialized = true;
        }

    } catch (error) {

        console.error("Controller API Error:", error);
        setControllerStatus(false);

    }

}

function setControllerStatus(isOnline) {
    const statusText = document.getElementById("controller-status-text");
    const statusDot = document.getElementById("controller-status-dot");
    if (statusText) statusText.textContent = isOnline ? "Controller Online" : "Controller Offline";
    if (statusDot) {
        statusDot.classList.toggle("offline", !isOnline);
        statusDot.setAttribute("aria-label", isOnline ? "Controller online" : "Controller offline");
    }
}


// =================================
// 2. Update Overview Cards
// =================================

function updateOverview(data) {

    const attackActive = Boolean(data.attack.active);
    const blockedSources = Array.isArray(data.blocked_sources) ? data.blocked_sources : [];

    const confidence = Number.isFinite(Number(data.attack.confidence))
        ? ` (${(Number(data.attack.confidence) * 100).toFixed(0)}%)` : "";
    document.getElementById("network-status").textContent =
        attackActive ? `Under Attack${confidence}` : "Normal";

    document.getElementById("active-attacks").textContent = attackActive ? "1" : "0";
    document.getElementById("blocked-count").textContent = blockedSources.length;
    document.getElementById("detection-status").textContent =
        data.detection_enabled ? "Enabled" : "Disabled";

}


// Synchronize the visible controls with the actual backend configuration.
function syncMitigationControls(data) {
    const detectionToggle = document.getElementById("detection-toggle");
    const mitigationToggle = document.getElementById("mitigation-toggle");
    const mitigationMode = document.getElementById("mitigation-mode");
    const rateLimitInput = document.getElementById("rate-limit");
    const rateLimitContainer = document.getElementById("rate-limit-container");

    if (detectionToggle) detectionToggle.checked = Boolean(data.detection_enabled);
    if (mitigationToggle) mitigationToggle.checked = Boolean(data.mitigation_enabled);

    const mode = data.mitigation_mode ||
        (Number(data.rate_limit_pps) > 0 ? "rate_limit" : "drop");

    if (mitigationMode) mitigationMode.value = mode;
    if (rateLimitInput && Number(data.rate_limit_pps) > 0) {
        rateLimitInput.value = data.rate_limit_pps;
    }
    if (rateLimitContainer) {
        rateLimitContainer.style.display = mode === "rate_limit" ? "block" : "none";
    }
}


// =================================
// 3. Update Blocked Sources
// =================================

function updateBlockedSources(data) {
    const table = document.getElementById("blocked-table");
    table.innerHTML = "";

    if (!data.blocked_sources || data.blocked_sources.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 2;
        cell.textContent = "No blocked sources";

        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    data.blocked_sources.forEach(ip => {
        const row = document.createElement("tr");

        const ipCell = document.createElement("td");
        ipCell.textContent = ip;

        const statusCell = document.createElement("td");
        statusCell.textContent = "Blocked";

        row.append(ipCell, statusCell);
        table.appendChild(row);
    });
}


function updateNetworkLinks(links) {
    const table = document.getElementById("links-table");
    if (!table) return;

    table.innerHTML = "";

    if (!Array.isArray(links) || links.length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 3;
        cell.textContent = "No network links available";
        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    links.forEach(link => {
        const row = document.createElement("tr");

        const sourceCell = document.createElement("td");
        sourceCell.textContent = link.src ?? "—";

        const destinationCell = document.createElement("td");
        destinationCell.textContent = link.dst ?? "—";

        const utilizationCell = document.createElement("td");
        const rawUtilization = Number(link.utilization);
        if (Number.isFinite(rawUtilization)) {
            // The Ryu controller reports utilization as a fraction from 0 to 1.
            const percentage = rawUtilization <= 1
                ? rawUtilization * 100
                : rawUtilization;
            utilizationCell.textContent = percentage.toFixed(2) + "%";
        } else {
            utilizationCell.textContent = "—";
        }

        row.append(sourceCell, destinationCell, utilizationCell);
        table.appendChild(row);
    });
}


async function fetchLinksData() {

    try {

        const response = await fetch("/api/links");

        if (!response.ok) {
            throw new Error("Failed to fetch links");
        }

        const data = await response.json();

        updateNetworkLinks(data);

    } catch (error) {

        console.error("Links API Error:", error);

    }

}


async function fetchFeaturesData() {

    try {

        const response = await fetch("/api/features");

        if (!response.ok) {
            throw new Error("Failed to fetch features");
        }

        const data = await response.json();

        updateFeatures(data);

    } catch (error) {

        console.error("Features API Error:", error);

    }

}


function updateFeatures(features) {
    const table = document.getElementById("features-table");
    if (!table) return;
    table.innerHTML = "";

    if (!features || Object.keys(features).length === 0) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 8;
        cell.textContent = "No feature data available yet.";
        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    const columns = [
        ["packet_rate", "packet_rate"],
        ["byte_rate", "byte_rate"],
        ["flow_count", "flow_count"],
        ["packets_per_flow", "packets_per_flow"],
        ["src_ip_entropy", "src_ip_entropy"],
        ["paired_flow_ratio", "paired_flow_ratio"]
    ];

    Object.entries(features).sort(([a], [b]) => {
        if (a === "10.0.0.100") return -1;
        if (b === "10.0.0.100") return 1;
        return a.localeCompare(b, undefined, { numeric: true });
    }).forEach(([ip, metrics]) => {
        const row = document.createElement("tr");
        if (ip === "10.0.0.100") row.classList.add("victim-row");

        const ipCell = document.createElement("td");
        ipCell.textContent = ip + (ip === "10.0.0.100" ? " (Victim)" : "");
        row.appendChild(ipCell);

        columns.forEach(([key]) => {
            const cell = document.createElement("td");
            const value = metrics[key];
            cell.textContent = value === undefined || value === null
                ? "—"
                : (Number.isFinite(Number(value)) ? Number(value).toFixed(key === "flow_count" ? 0 : 2) : value);
            row.appendChild(cell);
        });

        const statusCell = document.createElement("td");
        const status = metrics.status || "Unknown";
        statusCell.textContent = status;
        statusCell.className = status.toLowerCase() === "active" ? "status-active" : "status-idle";
        row.appendChild(statusCell);
        table.appendChild(row);
    });
}

// =================================
// 4. Initialize Dashboard
// =================================

fetchAttackData();


// Refresh data every 2 seconds

setInterval(fetchAttackData, 2000);


fetchLinksData();

setInterval(fetchLinksData, 2000);


fetchFeaturesData();

setInterval(fetchFeaturesData, 2000);



// =================================
// 5. Traffic Chart from Flows API
// =================================

let trafficHistory = [];
let trafficLabels = [];


async function fetchTrafficData() {

    try {

        const response = await fetch("/api/flows");

        if (!response.ok) {
            throw new Error("Failed to fetch traffic data");
        }

        const flows = await response.json();

        // Calculate total traffic in Mbps
        const totalMbps = flows.reduce(
            (total, flow) => total + flow.Mbps,
            0
        );

        const now = new Date();

        const label = now.toLocaleTimeString();

        trafficHistory.push(totalMbps);
        trafficLabels.push(label);

        // Keep the last 10 readings
        if (trafficHistory.length > 10) {
            trafficHistory.shift();
            trafficLabels.shift();
        }

        drawTrafficChart();

    } catch (error) {

        console.error("Traffic API Error:", error);

    }

}


// =================================
// 6. Draw Traffic Chart
// =================================

function drawTrafficChart() {

    const canvas = document.getElementById("trafficCanvas");
    const ctx = canvas.getContext("2d");

    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;

    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;

    ctx.scale(dpr, dpr);

    const width = rect.width;
    const height = rect.height;

    const padding = 45;

    const values = trafficHistory;

    if (values.length === 0) return;

    const maxObserved = Math.max(...values, 0);
    const hasLiveTraffic = maxObserved > 0;
    const maxValue = hasLiveTraffic ? Math.max(maxObserved * 1.2, 1.0) : 1.0;

    const chartWidth = width - padding * 2;
    const chartHeight = height - padding * 2;

    ctx.clearRect(0, 0, width, height);

    // Grid lines
    ctx.strokeStyle = "#253449";

    for (let i = 0; i <= 4; i++) {

        const y = padding + (chartHeight / 4) * i;

        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(width - padding, y);
        ctx.stroke();

    }

    if (!hasLiveTraffic) {
        ctx.fillStyle = "#94a3b8";
        ctx.font = "14px Arial";
        ctx.textAlign = "center";
        ctx.fillText("No active traffic — waiting for network data", width / 2, height / 2);
    }

    // Traffic line
    ctx.beginPath();

    values.forEach((value, index) => {

        const x = padding +
            (chartWidth / Math.max(values.length - 1, 1)) * index;

        const y = height - padding -
            (value / maxValue) * chartHeight;

        if (index === 0) {
            ctx.moveTo(x, y);
        } else {
            ctx.lineTo(x, y);
        }

    });

    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 3;
    ctx.stroke();

    // Data points
    values.forEach((value, index) => {

        const x = padding +
            (chartWidth / Math.max(values.length - 1, 1)) * index;

        const y = height - padding -
            (value / maxValue) * chartHeight;

        ctx.beginPath();
        ctx.arc(x, y, 4, 0, Math.PI * 2);

        ctx.fillStyle = "#38bdf8";
        ctx.fill();

    });

    // Time labels
    ctx.fillStyle = "#94a3b8";
    ctx.font = "11px Arial";
    ctx.textAlign = "center";

    trafficLabels.forEach((label, index) => {

        const x = padding +
            (chartWidth / Math.max(trafficLabels.length - 1, 1)) * index;

        ctx.fillText(label, x, height - 10);

    });

}


fetchTrafficData();

setInterval(fetchTrafficData, 2000);

window.addEventListener("resize", drawTrafficChart);



// =================================
// 7. Network Topology Visualization
// =================================

async function fetchTopologyData() {
    try {
        const [topologyResponse, linksResponse] = await Promise.all([
            fetch("/api/topology"),
            fetch("/api/links")
        ]);

        if (!topologyResponse.ok || !linksResponse.ok) {
            throw new Error("Failed to fetch topology data");
        }

        const topology = await topologyResponse.json();
        const links = await linksResponse.json();

        console.log("TOPOLOGY:", topology);
        console.log("HOSTS COUNT:", topology.hosts?.length);
        console.log("FIRST HOST:", topology.hosts?.[0]);

        drawTopology({
            ...topology,
            links: links
        });

    } catch (error) {
        console.error("Topology API Error:", error);
    }
}


function drawTopology(data) {
    const svg = document.getElementById("topologyCanvas");
    const NS = "http://www.w3.org/2000/svg";

    svg.innerHTML = "";
    svg.setAttribute("viewBox", "0 0 900 420");

    const switchIds = (data.switches || []).map(normalizeSwitchId);
    const isGrid6 = switchIds.length >= 6;
    const positions = isGrid6 ? {
        S1: { x: 180, y: 130 }, S2: { x: 450, y: 130 }, S3: { x: 720, y: 130 },
        S4: { x: 180, y: 300 }, S5: { x: 450, y: 300 }, S6: { x: 720, y: 300 }
    } : {
        S1: { x: 450, y: 290 }, S2: { x: 450, y: 130 },
        S3: { x: 180, y: 290 }, S4: { x: 720, y: 290 }
    };
    switchIds.forEach((id, index) => {
        if (!positions[id]) positions[id] = { x: 100 + (index % 4) * 220, y: 100 + Math.floor(index / 4) * 170 };
    });

    function normalizeSwitchId(id) {
        return String(id).toUpperCase();
    }

    function createElement(tag, attributes) {
        const element = document.createElementNS(NS, tag);

        Object.entries(attributes).forEach(([key, value]) => {
            element.setAttribute(key, value);
        });

        svg.appendChild(element);
        return element;
    }

    // Draw switch-to-switch links
    data.links.forEach(link => {
        const source = positions[normalizeSwitchId(link.src)];
        const destination = positions[normalizeSwitchId(link.dst)];

        if (!source || !destination) return;

        createElement("line", {
            x1: source.x,
            y1: source.y,
            x2: destination.x,
            y2: destination.y,
            class: "topology-link"
        });
    });

    // Group hosts by their connected switch
    const hostsBySwitch = {};

    data.hosts.forEach(host => {
        const switchId = normalizeSwitchId(host.switch);

        if (!hostsBySwitch[switchId]) {
            hostsBySwitch[switchId] = [];
        }

        hostsBySwitch[switchId].push(host);
    });

    // Draw hosts
    Object.entries(hostsBySwitch).forEach(([switchId, hosts]) => {
        const sw = positions[switchId];

        if (!sw) return;

        hosts.forEach((host, index) => {
            const offset = (index - (hosts.length - 1) / 2) * 58;

            const hostX = sw.x + offset;
            const hostY = sw.y < 200 ? sw.y - 85 : sw.y + 85;

            createElement("line", {
                x1: sw.x,
                y1: sw.y,
                x2: hostX,
                y2: hostY,
                class: "topology-link"
            });

            createElement("circle", {
                cx: hostX,
                cy: hostY,
                r: 19,
                class: "topology-host"
            });


            const ipLabel = createElement("text", {
                x: hostX,
                y: hostY + 34,
                class: "topology-ip"
            });

            ipLabel.textContent = host.ip || "";
        });
    });

    // Draw switches
    data.switches.forEach(sw => {
        const switchId = normalizeSwitchId(
            typeof sw === "string" ? sw : sw.id
        );

        const pos = positions[switchId];

        if (!pos) return;

        createElement("rect", {
            x: pos.x - 35,
            y: pos.y - 20,
            width: 70,
            height: 40,
            rx: 7,
            class: "topology-switch"
        });

        const label = createElement("text", {
            x: pos.x,
            y: pos.y + 5,
            class: "topology-text"
        });

        label.textContent = switchId;
    });
}


fetchTopologyData();
setInterval(fetchTopologyData, 5000);



// =================================
// Mitigation Mode UI
// =================================

const mitigationMode = document.getElementById("mitigation-mode");
const rateLimitContainer = document.getElementById("rate-limit-container");

if (mitigationMode && rateLimitContainer) {
    mitigationMode.addEventListener("change", function () {
        rateLimitContainer.style.display =
            this.value === "rate_limit" ? "block" : "none";
    });

    rateLimitContainer.style.display =
        mitigationMode.value === "rate_limit" ? "block" : "none";
}



// Apply Mitigation Configuration

const applyConfigButton = document.getElementById("apply-config");
const configMessage = document.getElementById("config-message");

if (applyConfigButton && configMessage) applyConfigButton.addEventListener("click", async () => {
    const detectionEnabled =
        document.getElementById("detection-toggle").checked;

    const mitigationEnabled =
        document.getElementById("mitigation-toggle").checked;

    const mitigationMode =
        document.getElementById("mitigation-mode").value;

    const rateLimitPps =
        Number(document.getElementById("rate-limit").value);

    if (mitigationMode === "rate_limit" &&
        (!Number.isInteger(rateLimitPps) || rateLimitPps < 1)) {
        configMessage.textContent = "Enter a valid positive PPS value.";
        return;
    }

    const config = {
        detection_enabled: detectionEnabled,
        mitigation_enabled: mitigationEnabled,
        mitigation_mode: mitigationMode,
        rate_limit_pps: mitigationMode === "drop" ? 0 : rateLimitPps
    };

    configMessage.textContent = "Applying configuration...";
    applyConfigButton.disabled = true;

    try {
        const response = await fetch("/api/config", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(config)
        });

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(result.message || "Configuration failed");
        }

        configMessage.textContent = "Configuration applied successfully.";

    } catch (error) {
        configMessage.textContent = "Error: " + error.message;

    } finally {
        applyConfigButton.disabled = false;
    }
});