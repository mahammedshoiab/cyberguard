
const API_URL = "/api/analyze";
const HISTORY_URL = "/api/history";
const NETWORK_URL = "/api/network";
const LIVE_ANALYSIS_URL = "/api/analyze-live";

const SETTINGS_KEY = "cyberguard_settings";

// Dashboard settings
let monitoringEnabled = true;
let refreshInterval = 5000;

let networkTimer = null;
let analysisTimer = null;
let historyTimer = null;


// Demo activities for testing the detection engine
const testActivities = {
    normal: {
        source_ip: "192.168.1.10",
        connection_count: 5,
        failed_logins: 0,
        bytes_sent: 1200
    },

    brute: {
        source_ip: "192.168.1.50",
        connection_count: 30,
        failed_logins: 25,
        bytes_sent: 5000
    },

    scan: {
        source_ip: "192.168.1.60",
        connection_count: 100,
        failed_logins: 0,
        bytes_sent: 10000
    },

    traffic: {
        source_ip: "192.168.1.70",
        connection_count: 20,
        failed_logins: 0,
        bytes_sent: 1000000
    }
};


// Format bytes into readable values
function formatBytes(bytes) {
    const value = Number(bytes) || 0;

    if (value < 1024) {
        return `${value} B`;
    }

    if (value < 1024 * 1024) {
        return `${(value / 1024).toFixed(2)} KB`;
    }

    if (value < 1024 * 1024 * 1024) {
        return `${(value / (1024 * 1024)).toFixed(2)} MB`;
    }

    return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}


// Format timestamps
function formatTime(timestamp) {
    if (!timestamp) {
        return new Date().toLocaleString();
    }

    const date = new Date(timestamp);

    if (Number.isNaN(date.getTime())) {
        return String(timestamp);
    }

    return date.toLocaleString();
}


// Safely display text in an element
function setText(elementId, value) {
    const element = document.getElementById(elementId);

    if (element) {
        element.textContent = value ?? "";
    }
}


// Load settings from browser storage
function loadSettings() {
    try {
        const savedSettings = localStorage.getItem(SETTINGS_KEY);

        if (savedSettings) {
            const settings = JSON.parse(savedSettings);

            monitoringEnabled =
                settings.monitoringEnabled !== false;

            const savedInterval = Number(
                settings.refreshInterval
            );

            if ([5, 10, 15, 30].includes(savedInterval)) {
                refreshInterval = savedInterval * 1000;
            }
        }
    } catch (error) {
        console.error("Could not load settings:", error);
    }

    const monitoringToggle =
        document.getElementById("monitoringToggle");

    const refreshSelect =
        document.getElementById("refreshInterval");

    if (monitoringToggle) {
        monitoringToggle.checked = monitoringEnabled;
    }

    if (refreshSelect) {
        refreshSelect.value = String(
            refreshInterval / 1000
        );
    }

    updateMonitoringMessage();
}


// Save settings to browser storage
function saveSettings() {
    const monitoringToggle =
        document.getElementById("monitoringToggle");

    const refreshSelect =
        document.getElementById("refreshInterval");

    if (monitoringToggle) {
        monitoringEnabled = monitoringToggle.checked;
    }

    if (refreshSelect) {
        const selectedInterval = Number(
            refreshSelect.value
        );

        if ([5, 10, 15, 30].includes(selectedInterval)) {
            refreshInterval = selectedInterval * 1000;
        }
    }

    const settings = {
        monitoringEnabled,
        refreshInterval: refreshInterval / 1000
    };

    try {
        localStorage.setItem(
            SETTINGS_KEY,
            JSON.stringify(settings)
        );

        setText(
            "settingsMessage",
            "Settings saved successfully."
        );

    } catch (error) {
        console.error("Could not save settings:", error);

        setText(
            "settingsMessage",
            "Could not save settings in this browser."
        );
    }

    startDashboardTimers();
    updateMonitoringMessage();
}


// Update monitoring status message
function updateMonitoringMessage() {
    const toggle = document.getElementById(
        "monitoringToggle"
    );

    const label = toggle?.parentElement?.querySelector("span");

    if (label) {
        label.textContent = monitoringEnabled
            ? "Enabled"
            : "Disabled";
    }

    if (!monitoringEnabled) {
        setText(
            "liveNetworkTimestamp",
            "Network monitoring is disabled in Settings."
        );

        setText(
            "liveThreatTimestamp",
            "Live threat analysis is paused."
        );
    }
}


// Stop all dashboard timers
function stopDashboardTimers() {
    if (networkTimer !== null) {
        clearInterval(networkTimer);
        networkTimer = null;
    }

    if (analysisTimer !== null) {
        clearInterval(analysisTimer);
        analysisTimer = null;
    }

    if (historyTimer !== null) {
        clearInterval(historyTimer);
        historyTimer = null;
    }
}


// Start dashboard timers using current settings
function startDashboardTimers() {
    stopDashboardTimers();

    // History continues updating even if monitoring is paused
    loadHistory();

    historyTimer = setInterval(
        loadHistory,
        15000
    );

    if (!monitoringEnabled) {
        setText("liveThreatStatus", "PAUSED");
        setText("liveMLStatus", "PAUSED");
        return;
    }

    // Update network information using selected interval
    loadLiveNetwork();

    networkTimer = setInterval(
        loadLiveNetwork,
        refreshInterval
    );

    // Run live analysis at the selected interval
    loadLiveAnalysis();

    analysisTimer = setInterval(
        loadLiveAnalysis,
        refreshInterval
    );
}


// Display the result of a simulated test
async function sendTest(type) {
    const resultBox = document.getElementById("result");

    if (!testActivities[type]) {
        if (resultBox) {
            resultBox.textContent = "Unknown test activity.";
        }
        return;
    }

    if (resultBox) {
        resultBox.textContent = "Analyzing test activity...";
    }

    try {
        const response = await fetch(API_URL, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(testActivities[type])
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "API request failed."
            );
        }

        const analysis = data.analysis || data;

        const status = analysis.status || "UNKNOWN";

        const threats = Array.isArray(analysis.threats)
            ? analysis.threats
            : [];

        const threatText = threats.length
            ? threats.join(", ")
            : "No specific threats reported.";

        const mlText = analysis.ml_message ||
            (analysis.ml_anomaly
                ? "Machine learning detected an anomaly."
                : "No ML anomaly reported.");

        if (resultBox) {
            resultBox.textContent =
                `Test: ${type.toUpperCase()}\n` +
                `Status: ${status}\n` +
                `Threats: ${threatText}\n` +
                `ML: ${mlText}\n` +
                `Source: ${testActivities[type].source_ip}`;
        }

        await loadHistory();

    } catch (error) {
        console.error("Test analysis error:", error);

        if (resultBox) {
            resultBox.textContent =
                `Error analyzing test: ${error.message}`;
        }
    }
}


// Load current network statistics
async function loadLiveNetwork() {
    if (!monitoringEnabled) {
        return;
    }

    try {
        const response = await fetch(NETWORK_URL);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Network API failed."
            );
        }

        const activity =
            data.activity || data.network || data;

        setText(
            "liveConnections",
            activity.connection_count ??
            activity.total_connections ??
            0
        );

        setText(
            "liveActiveConnections",
            activity.active_connections ??
            activity.active_connection_count ??
            0
        );

        setText(
            "liveBytesSent",
            formatBytes(activity.bytes_sent)
        );

        setText(
            "liveBytesReceived",
            formatBytes(activity.bytes_received)
        );

        setText(
            "liveNetworkTimestamp",
            `Last network update: ${new Date().toLocaleTimeString()}`
        );

    } catch (error) {
        console.error("Network statistics error:", error);

        setText(
            "liveNetworkTimestamp",
            `Network statistics unavailable: ${error.message}`
        );
    }
}


// Automatically analyze live network changes
async function loadLiveAnalysis() {
    if (!monitoringEnabled) {
        return;
    }

    const resultBox = document.getElementById(
        "liveThreatResult"
    );

    try {
        const response = await fetch(
            LIVE_ANALYSIS_URL,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({})
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "Live analysis API failed."
            );
        }

        // First request captures the baseline
        if (data.baseline === true || !data.analysis) {
            setText("liveThreatStatus", "BASELINE");
            setText("liveMLStatus", "WAITING");

            if (resultBox) {
                resultBox.textContent =
                    data.message ||
                    "Network baseline captured. Waiting for the next sample.";
            }

            setText(
                "liveThreatTimestamp",
                `Baseline captured: ${new Date().toLocaleTimeString()}`
            );

            return;
        }

        const analysis = data.analysis || data;

        const status = analysis.status || "UNKNOWN";

        const mlAnomaly = Boolean(
            analysis.ml_anomaly
        );

        const threats = Array.isArray(analysis.threats)
            ? analysis.threats
            : [];

        setText("liveThreatStatus", status);

        setText(
            "liveMLStatus",
            mlAnomaly ? "ANOMALY" : "NORMAL"
        );

        const threatText = threats.length
            ? threats.join(", ")
            : "No rule-based threats reported.";

        const mlText = analysis.ml_message ||
            (mlAnomaly
                ? "ML model reported unusual activity."
                : "ML model did not report an anomaly.");

        if (resultBox) {
            resultBox.textContent =
                `Status: ${status}\n` +
                `Threats: ${threatText}\n` +
                `Machine Learning: ${mlText}\n` +
                `Traffic change: ${formatBytes(data.bytes_sent_since_last_check || 0)}`;
        }

        setText(
            "liveThreatTimestamp",
            `Last analysis: ${new Date().toLocaleTimeString()}`
        );

        await loadHistory();

    } catch (error) {
        console.error(
            "Live threat analysis error:",
            error
        );

        setText("liveThreatStatus", "ERROR");
        setText("liveMLStatus", "ERROR");

        if (resultBox) {
            resultBox.textContent =
                `Live analysis unavailable: ${error.message}`;
        }

        setText(
            "liveThreatTimestamp",
            `Analysis error: ${new Date().toLocaleTimeString()}`
        );
    }
}


// Load threat history from Flask API
async function loadHistory() {
    const table = document.getElementById(
        "activityTable"
    );

    try {
        const response = await fetch(HISTORY_URL);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "History API failed."
            );
        }

        const records = Array.isArray(data)
            ? data
            : data.history ||
              data.records ||
              data.threats ||
              [];

        if (!Array.isArray(records)) {
            throw new Error(
                "Unexpected history response."
            );
        }

        let threatCount = 0;
        let normalCount = 0;

        records.forEach(record => {
            const status = String(
                record.status ||
                record.analysis?.status ||
                "UNKNOWN"
            ).toUpperCase();

            if (
                status === "SUSPICIOUS" ||
                status === "THREAT" ||
                status === "MALICIOUS" ||
                status === "CRITICAL"
            ) {
                threatCount++;
            } else if (
                status === "NORMAL" ||
                status === "SAFE"
            ) {
                normalCount++;
            }
        });

        setText("totalActivities", records.length);
        setText("threatCount", threatCount);
        setText("normalCount", normalCount);

        if (!table) {
            return;
        }

        table.replaceChildren();

        if (records.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 4;
            cell.textContent =
                "No activity recorded yet.";

            row.appendChild(cell);
            table.appendChild(row);
            return;
        }

        // Show the latest 10 records
        records.slice(0, 10).forEach(record => {
            const row = document.createElement("tr");

            const sourceCell = document.createElement("td");
            const activityCell = document.createElement("td");
            const statusCell = document.createElement("td");
            const timeCell = document.createElement("td");

            const source =
                record.source_ip ||
                record.activity?.source_ip ||
                "LOCAL_SYSTEM";

            const activity =
                record.activity_type ||
                record.activity_name ||
                record.activity ||
                (Array.isArray(record.threats)
                    ? record.threats.join(", ")
                    : "Network activity");

            const status =
                record.status ||
                record.analysis?.status ||
                "UNKNOWN";

            const timestamp =
                record.timestamp ||
                record.created_at ||
                record.time;

            sourceCell.textContent = source;

            activityCell.textContent =
                typeof activity === "string"
                    ? activity
                    : "Network activity";

            statusCell.textContent = status;
            timeCell.textContent = formatTime(timestamp);

            row.append(
                sourceCell,
                activityCell,
                statusCell,
                timeCell
            );

            table.appendChild(row);
        });

    } catch (error) {
        console.error(
            "Threat history error:",
            error
        );

        if (table) {
            table.replaceChildren();

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 4;
            cell.textContent =
                `Could not load history: ${error.message}`;

            row.appendChild(cell);
            table.appendChild(row);
        }
    }
}


// Initialize dashboard and settings
document.addEventListener("DOMContentLoaded", () => {
    loadSettings();

    const saveButton = document.getElementById(
        "saveSettings"
    );

    if (saveButton) {
        saveButton.addEventListener(
            "click",
            saveSettings
        );
    }

    startDashboardTimers();
});
