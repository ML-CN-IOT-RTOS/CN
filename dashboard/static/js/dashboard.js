// =================================
// 1. Update Overview Cards
// =================================

function updateOverview() {

    const attackActive = mockData.attack.active;

    document.getElementById("network-status").textContent =
        attackActive ? "Under Attack" : "Normal";

    document.getElementById("active-attacks").textContent =
        attackActive ? "1" : "0";

    document.getElementById("blocked-count").textContent =
        mockData.blocked_sources.length;

    document.getElementById("detection-status").textContent =
        mockData.detection_enabled ? "Enabled" : "Disabled";
}


// =================================
// 2. Update Attack Features
// =================================

function updateFeatures() {

    const table = document.getElementById("features-table");

    table.innerHTML = "";

    Object.entries(mockData.features).forEach(([ip, features]) => {

        Object.entries(features).forEach(([key, value]) => {

            const row = document.createElement("tr");

            row.innerHTML = `
                <td>${ip} - ${key}</td>
                <td>${value}</td>
            `;

            table.appendChild(row);

        });

    });

}


// =================================
// 3. Update Blocked Sources
// =================================

function updateBlockedSources() {

    const table = document.getElementById("blocked-table");

    table.innerHTML = "";

    mockData.blocked_sources.forEach(ip => {

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>${ip}</td>
            <td>Blocked</td>
        `;

        table.appendChild(row);

    });

}


// =================================
// 4. Update Network Links
// =================================

function updateNetworkLinks() {

    const table = document.getElementById("links-table");

    table.innerHTML = "";

    mockData.links.forEach(link => {

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>${link.src}</td>
            <td>${link.dst}</td>
            <td>${link.utilization}%</td>
        `;

        table.appendChild(row);

    });

}


// =================================
// 5. Initialize Dashboard
// =================================

function initializeDashboard() {

    updateOverview();

    updateFeatures();

    updateBlockedSources();

    updateNetworkLinks();

}


// Run Dashboard

initializeDashboard();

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

    const values = mockData.traffic.values;
    const labels = mockData.traffic.labels;

    const padding = 40;
    const maxValue = Math.max(...values) * 1.2;

    const chartWidth = width - padding * 2;
    const chartHeight = height - padding * 2;

    ctx.clearRect(0, 0, width, height);

    // Draw horizontal grid lines

    ctx.strokeStyle = "#253449";
    ctx.lineWidth = 1;

    for (let i = 0; i <= 4; i++) {

        const y = padding + (chartHeight / 4) * i;

        ctx.beginPath();
        ctx.moveTo(padding, y);
        ctx.lineTo(width - padding, y);
        ctx.stroke();

    }

    // Draw traffic line

    ctx.beginPath();

    values.forEach((value, index) => {

        const x = padding + (chartWidth / (values.length - 1)) * index;

        const y = height - padding - (value / maxValue) * chartHeight;

        if (index === 0) {
            ctx.moveTo(x, y);
        } else {
            ctx.lineTo(x, y);
        }

    });

    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 3;
    ctx.stroke();

    // Draw points

    values.forEach((value, index) => {

        const x = padding + (chartWidth / (values.length - 1)) * index;

        const y = height - padding - (value / maxValue) * chartHeight;

        ctx.beginPath();
        ctx.arc(x, y, 4, 0, Math.PI * 2);

        ctx.fillStyle = "#38bdf8";
        ctx.fill();

    });

    // Draw time labels

    ctx.fillStyle = "#94a3b8";
    ctx.font = "12px Arial";
    ctx.textAlign = "center";

    labels.forEach((label, index) => {

        const x = padding + (chartWidth / (labels.length - 1)) * index;

        ctx.fillText(label, x, height - 10);

    });

    // Draw chart title

    ctx.textAlign = "left";
    ctx.fillStyle = "#94a3b8";

    ctx.fillText("Traffic Level", padding, 18);

}


// Initialize chart

drawTrafficChart();

window.addEventListener("resize", drawTrafficChart);