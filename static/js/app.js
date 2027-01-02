
/* SOC Automation Center - shared interface behavior */

document.addEventListener("DOMContentLoaded", () => {

    // ==========================================
    // 1. FORM BEHAVIOR
    // ==========================================

    document.querySelectorAll("form").forEach((form) => {
        form.addEventListener("submit", () => {
            const button = form.querySelector(
                'button[type="submit"], button:not([type])'
            );

            if (button && !form.hasAttribute("data-confirm")) {
                button.dataset.originalText = button.textContent;
            }
        });
    });


    // ==========================================
    // 2. DASHBOARD STATISTICS AND CHARTS
    // ==========================================

    const dashboardStats = document.querySelector(".dashboard-stats");

    async function updateDashboard() {
        if (!dashboardStats) return;

        try {
            const response = await fetch("/api/dashboard/updates", {
                method: "GET",
                cache: "no-store",
                headers: { Accept: "application/json" }
            });

            if (!response.ok) return;

            const data = await response.json();
            const totals = data.totals || {};

            const metrics = {
                "metric-total": totals.total,
                "metric-critical": totals.critical,
                "metric-l1": totals.l1,
                "metric-l2": totals.l2,
                "metric-incidents": totals.incidents,
                "metric-l2-average": data.avg_l2_display
            };

            Object.entries(metrics).forEach(([id, value]) => {
                const element = document.getElementById(id);

                if (element && value !== undefined) {
                    element.textContent = value;
                }
            });

            const severityData = data.severity_data || [];
            const statusData = data.status_data || [];

            const chartMaximum = Math.max(
                1,
                ...severityData.map(item => Number(item.total) || 0),
                ...statusData.map(item => Number(item.total) || 0)
            );

            updateChart(
                "Alerts by Severity",
                severityData,
                chartMaximum
            );

            updateChart(
                "Alerts by Status",
                statusData,
                chartMaximum
            );

        } catch (error) {
            console.error("Dashboard update error:", error);
        }
    }


    function updateChart(title, items, chartMaximum) {
        const panels = document.querySelectorAll(".analytics-panel");

        const panel = Array.from(panels).find(element =>
            element.querySelector("h2")?.textContent.trim() === title
        );

        if (!panel) return;

        const rows = panel.querySelectorAll(".chart-row");

        items.forEach((item, index) => {
            const row = rows[index];

            if (!row) return;

            const progress = row.querySelector(".chart-progress");
            const value = row.querySelector(".chart-value");

            if (!progress || !value) return;

            const total = Number(item.total) || 0;

            progress.max = chartMaximum;
            progress.value = total;
            value.textContent = total;

            const track = row.querySelector(".chart-track");

            if (track) {
                track.setAttribute(
                    "aria-label",
                    `${item.label}: ${total} alerts`
                );
            }
        });
    }


    // ==========================================
    // 3. ALERT SOUND SYSTEM
    // ==========================================

    let alertAudioContext = null;
    let audioUnlocked = false;

    async function unlockAlertAudio() {
        const AudioContext =
            window.AudioContext || window.webkitAudioContext;

        if (!AudioContext) {
            console.error("Web Audio API is not supported.");
            return;
        }

        try {
            if (!alertAudioContext) {
                alertAudioContext = new AudioContext();
            }

            if (alertAudioContext.state === "suspended") {
                await alertAudioContext.resume();
            }

            audioUnlocked = alertAudioContext.state === "running";

            console.log("SOC alert audio:", alertAudioContext.state);

        } catch (error) {
            console.error("Audio unlock error:", error);
        }
    }

    document.addEventListener("pointerdown", unlockAlertAudio, {
        once: true
    });

    document.addEventListener("keydown", unlockAlertAudio, {
        once: true
    });


    async function playAlertSound(severity) {
        if (severity !== "Critical" && severity !== "High") {
            return;
        }

        try {
            if (!audioUnlocked || !alertAudioContext) {
                await unlockAlertAudio();
            }

            if (!alertAudioContext) return;

            if (alertAudioContext.state !== "running") {
                await alertAudioContext.resume();
            }

            if (alertAudioContext.state !== "running") {
                console.warn("Alert sound blocked by browser.");
                return;
            }

            const context = alertAudioContext;
            const oscillator = context.createOscillator();
            const gain = context.createGain();

            oscillator.connect(gain);
            gain.connect(context.destination);

            oscillator.type = "sine";

            oscillator.frequency.value =
                severity === "Critical" ? 880 : 660;

            const now = context.currentTime;

            gain.gain.setValueAtTime(0.0001, now);

            gain.gain.exponentialRampToValueAtTime(
                0.25,
                now + 0.05
            );

            gain.gain.exponentialRampToValueAtTime(
                0.0001,
                now + 0.4
            );

            oscillator.start(now);
            oscillator.stop(now + 0.4);

        } catch (error) {
            console.error("Alert sound error:", error);
        }
    }


    // ==========================================
    // 4. NEW ALERT POPUP NOTIFICATIONS
    // ==========================================

    function showAlertNotification(alert) {
        let container = document.getElementById("soc-notifications");

        if (!container) {
            container = document.createElement("div");

            container.id = "soc-notifications";

            container.style.cssText = `
                position: fixed;
                top: 85px;
                right: 20px;
                z-index: 99999;
                display: flex;
                flex-direction: column;
                gap: 12px;
                width: min(360px, calc(100vw - 40px));
            `;

            document.body.appendChild(container);
        }

        const notification = document.createElement("div");

        const borderColor =
            alert.severity === "Critical" ? "#ef4444" :
            alert.severity === "High" ? "#f59e0b" :
            alert.severity === "Medium" ? "#eab308" :
            "#22c55e";

        notification.style.cssText = `
            background: #17212e;
            color: #ffffff;
            border: 1px solid #3b82f6;
            border-left: 5px solid ${borderColor};
            border-radius: 10px;
            padding: 15px;
            box-shadow: 0 8px 25px rgba(0,0,0,.3);
        `;

        const heading = document.createElement("strong");
        heading.textContent = "New Security Alert";

        const details = document.createElement("p");

        details.textContent =
            alert.name || "New alert detected";

        details.style.margin = "8px 0";

        const severity = document.createElement("small");

        severity.textContent =
            `Severity: ${alert.severity || "Unknown"}`;

        const link = document.createElement("a");

        link.href =
            `/alerts/${encodeURIComponent(alert.id)}`;

        link.textContent = "View alert →";

        link.style.cssText = `
            display: block;
            margin-top: 10px;
            color: #60a5fa;
            text-decoration: none;
            font-weight: bold;
        `;

        notification.append(
            heading,
            details,
            severity,
            link
        );

        container.prepend(notification);

        window.setTimeout(() => {
            notification.remove();

            if (container.children.length === 0) {
                container.remove();
            }

        }, 7000);
    }


    // ==========================================
    // 5. ALERT TABLE
    // ==========================================

    const livePanel =
        document.querySelector("[data-live-alerts]");

    function createCell(value) {
        const cell = document.createElement("td");

        cell.textContent =
            value === null ||
            value === undefined ||
            value === ""
                ? "—"
                : String(value);

        return cell;
    }


    function updateAlertTable(alerts) {
        if (!livePanel) return;

        const tbody =
            livePanel.querySelector("#live-dashboard-alert-rows") ||
            livePanel.querySelector("#live-alert-rows") ||
            livePanel.querySelector("tbody");

        if (!tbody) return;

        const isDashboardPreview =
            tbody.id === "live-dashboard-alert-rows";

        // Dashboard: show only four newest alerts.
        // All Alerts page: show every alert returned by Flask.
        const displayedAlerts = isDashboardPreview
            ? alerts.slice(0, 4)
            : alerts;

        const fragment = document.createDocumentFragment();

        if (!Array.isArray(displayedAlerts) || displayedAlerts.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = isDashboardPreview ? 6 : 8;
            cell.className = "empty";
            cell.textContent = "No alerts are currently available.";

            row.appendChild(cell);
            fragment.appendChild(row);

        } else {
            displayedAlerts.forEach(alert => {
                const row = document.createElement("tr");

                // 1. Alert ID
                row.appendChild(
                    createCell(`#${alert.id}`)
                );

                // 2. Alert name
                const nameCell = document.createElement("td");
                const nameLink = document.createElement("a");

                nameLink.href =
                    `/alerts/${encodeURIComponent(alert.id)}`;

                nameLink.textContent =
                    alert.name || "Unnamed alert";

                nameCell.appendChild(nameLink);
                row.appendChild(nameCell);

                // 3. Severity
                const severityCell = document.createElement("td");
                const severityBadge =
                    document.createElement("span");

                severityBadge.className =
                    `severity ${(alert.severity || "").toLowerCase()}`;

                severityBadge.textContent =
                    alert.severity || "—";

                severityCell.appendChild(severityBadge);
                row.appendChild(severityCell);

                if (isDashboardPreview) {

                    // Dashboard columns:
                    // ID, Alert, Severity, Status, Owner, Created

                    row.appendChild(createCell(alert.status));

                    row.appendChild(
                        createCell(
                            alert.owner_name ||
                            alert.owner ||
                            "Unassigned"
                        )
                    );

                    row.appendChild(
                        createCell(alert.created_at)
                    );

                } else {

                    // All Alerts columns:
                    // ID, Alert, Severity, Source IP, Status,
                    // Owner, Source, Action

                    row.appendChild(
                        createCell(alert.source_ip)
                    );

                    row.appendChild(
                        createCell(alert.status)
                    );

                    row.appendChild(
                        createCell(
                            alert.owner_name ||
                            alert.owner ||
                            "Unassigned"
                        )
                    );

                    row.appendChild(
                        createCell(alert.source)
                    );

                    const actionCell = document.createElement("td");
                    const openLink = document.createElement("a");

                    openLink.className = "button small";

                    openLink.href =
                        `/alerts/${encodeURIComponent(alert.id)}`;

                    openLink.textContent = "Open";

                    actionCell.appendChild(openLink);
                    row.appendChild(actionCell);
                }

                fragment.appendChild(row);
            });
        }

        tbody.replaceChildren(fragment);
    }


    // ==========================================
    // 6. AUTOMATIC ALERT UPDATES
    // ==========================================

    // Use the endpoint configured by the current page.
    // Dashboard requests four alerts.
    // All Alerts page requests all alerts.
    const alertEndpoint =
        livePanel?.dataset.liveAlerts || "/api/alerts/updates";

    let previousAlertIds = new Set();

    let alertSnapshotInitialized = false;

    let globalAlertPolling = false;


    async function checkGlobalAlerts() {

        try {
            const response = await fetch(alertEndpoint, {
                method: "GET",
                cache: "no-store",
                headers: {
                    Accept: "application/json"
                }
            });

            if (!response.ok) {
                throw new Error(
                    `Alert request failed: ${response.status}`
                );
            }

            const payload = await response.json();

            const alerts = Array.isArray(payload.state)
                ? payload.state
                : [];

            // First request: display existing alerts without notifications.
            if (!alertSnapshotInitialized) {

                previousAlertIds = new Set(
                    alerts
                        .filter(alert =>
                            alert.id !== undefined &&
                            alert.id !== null
                        )
                        .map(alert => String(alert.id))
                );

                alertSnapshotInitialized = true;

                if (livePanel) {
                    updateAlertTable(alerts);
                }

                return;
            }

            // Detect newly received alerts.
            const newAlerts = alerts.filter(alert =>
                alert.id !== undefined &&
                alert.id !== null &&
                !previousAlertIds.has(String(alert.id))
            );

            previousAlertIds = new Set(
                alerts
                    .filter(alert =>
                        alert.id !== undefined &&
                        alert.id !== null
                    )
                    .map(alert => String(alert.id))
            );

            // Update the table.
            // Dashboard is limited to four by updateAlertTable().
            // All Alerts page remains unlimited.
            if (livePanel) {
                updateAlertTable(alerts);
            }

            // Notify about newly received alerts only.
            newAlerts.reverse().forEach(alert => {
                playAlertSound(alert.severity);
                showAlertNotification(alert);
            });

        } catch (error) {
            console.error(
                "Global alert polling error:",
                error
            );
        }
    }


    async function runGlobalAlertPolling() {

        if (globalAlertPolling || document.hidden) {
            return;
        }

        globalAlertPolling = true;

        try {
            await checkGlobalAlerts();

        } finally {
            globalAlertPolling = false;
        }
    }

    runGlobalAlertPolling();

    window.setInterval(() => {
        runGlobalAlertPolling();
    }, 5000);


    // ==========================================
    // 7. DASHBOARD AUTOMATIC REFRESH
    // ==========================================

    if (dashboardStats) {

        let dashboardPolling = false;

        updateDashboard();

        window.setInterval(async () => {

            if (dashboardPolling || document.hidden) {
                return;
            }

            dashboardPolling = true;

            try {
                await updateDashboard();

            } finally {
                dashboardPolling = false;
            }

        }, 5000);
    }

});
