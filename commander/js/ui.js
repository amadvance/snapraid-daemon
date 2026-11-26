// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2025 Andrea Mazzoleni

import { formatMemorySize, formatDiskSize, formatFullTime, formatSeconds, formatRelativeTime, formatDuration, formatAgoMins, formatAgoDays, formatSignal, formatHistory, escHtml, escAttr, Icons } from './utils.js';

/* --- Shared Components --- */
const badge = (text, color) => `<span class="badge badge-${color}">${text}</span>`;

export { escHtml, escAttr };
export const esc = (str) => str.replace(/'/g, "\\'");

/**
 * Calculates a numerical score for a version string to allow easy comparisons.
 * * Formula: 
 * Score = (major * 10000) + (minor * 100) + Modifier
 * * Modifiers:
 * - Stable: +99
 * - RC (Release Candidate): +50 + N (where N is the RC version number)
 * - Beta: +N (where N is the Beta version number)
 * * Examples:
 * - "14.4"       -> (14 * 10000) + (4 * 100) + 99        = 140499 (Stable)
 * - "14.4rc1"    -> (14 * 10000) + (4 * 100) + (50 + 1)  = 140451 (RC 1)
 * - "14.4rc2"    -> (14 * 10000) + (4 * 100) + (50 + 2)  = 140452 (RC 2)
 * - "14.4beta1"  -> (14 * 10000) + (4 * 100) + 1         = 140401 (Beta 1)
 * - "14.4beta2"  -> (14 * 10000) + (4 * 100) + 2         = 140402 (Beta 2)
 */
const getVersionScore = (v) => {
    if (!v) return 0;

    // Extract major and minor numbers
    const match = v.match(/^(\d+)\.(\d+)/);
    if (!match) return 0;

    const major = parseInt(match[1], 10);
    const minor = parseInt(match[2], 10);

    let score = (major * 10000) + (minor * 100);

    // Extract the release modifier number N if it exists (e.g., rc1 -> 1, beta2 -> 2)
    const rcMatch = v.match(/rc(\d+)/i);
    const betaMatch = v.match(/beta(\d+)/i);

    // Apply positive modifiers based on release tier
    if (rcMatch) {
        const n = parseInt(rcMatch[1], 10);
        score += (50 + n);
    } else if (betaMatch) {
        const n = parseInt(betaMatch[1], 10);
        score += n;
    } else {
        score += 99;
    }

    return score;
};

const healthBadge = (health) => {
    const map = { passed: 'green', prefail: 'yellow', failing: 'red', corrupt: 'purple', pending: 'grey', degraded: 'orange' };
    return badge(health, map[health] || 'grey');
};

const statusBadge = (task) => {
    const map = {
        queued: 'grey', starting: 'yellow', processing: 'blue',
        stopping: 'purple', finalizing: 'purple', terminated: 'green', canceled: 'red', signaled: 'red'
    };
    let color = map[task.status] || 'grey';

    if (task.status === 'terminated' && task.command === 'diff' && task.exit_code === 2) {
        return badge('differences', 'yellow');
    }

    if (task.status === 'terminated' && task.exit_code !== 0) {
        return badge('error', 'red');
    }

    if (task.status === 'terminated') {
        // a zero exit code doesn't exclude non-fatal errors and warnings, like disks sharing the same physical device
        if ((task.messages || []).some(m => m.level === 'error' || m.level === 'fatal')) {
            return badge('warning', 'yellow');
        }
        return badge('success', 'green');
    }

    return badge(task.status, color);
};

/**
 * Renders a temperature sparkline by measuring its parent container
 * to ensure a 1:1 pixel-accurate render.
 * @param {string} containerId - The ID of the div to fill.
 * @param {Array} temperaturaArray - Array of integers (0 for standby).
 * @param {number} minTemp - Minimum temperature recorded.
 * @param {number} maxTemp - Maximum temperature recorded.
 */
export function renderTempSparkline(containerId, temperaturaArray, minTemp, maxTemp, warningTemp, criticalTemp, dangerTemp) {
    const container = document.getElementById(containerId);
    if (!container || !temperaturaArray || temperaturaArray.length === 0) return;

    // 1. Capture actual pixel dimensions
    const width = container.clientWidth;
    const height = container.clientHeight;

    // 2. Define Layout (Padding for labels)
    const margin = { top: 10, right: 10, bottom: 10, left: 35 };
    const chartWidth = width - margin.left - margin.right;
    const chartHeight = height - margin.top - margin.bottom;

    const dataLen = temperaturaArray.length;
    const maxIndex = dataLen > 1 ? dataLen - 1 : 1;

    const warnLimit = warningTemp != null ? warningTemp : 40;
    const critLimit = criticalTemp != null ? criticalTemp : 45;
    const dangerLimit = dangerTemp != null ? dangerTemp : 50;

    const axisMin = 20;
    const maxObserved = temperaturaArray.reduce((max, val) => Math.max(max, val), maxTemp || 0);
    const axisMax = Math.ceil(Math.max(dangerLimit + 10, maxObserved) / 10) * 10;
    const axisMid = Math.round((axisMin + axisMax) / 2 / 5) * 5;

    // 3. Coordinate Math (Actual Pixels)
    const getY = (temp) => {
        const normalized = (temp - axisMin) / (axisMax - axisMin);
        return chartHeight - (normalized * chartHeight) + margin.top;
    };

    const getX = (index) => (index / maxIndex) * chartWidth + margin.left;

    const getColor = (temp) => {
        if (temp < warnLimit) return '#00d2ff';   // Cyan
        if (temp < critLimit) return '#ffcc00';   // Yellow
        if (temp < dangerLimit) return '#ff9900'; // Orange
        return '#ff4d4d';                         // Red
    };

    // 4. Build SVG String
    let svg = `<svg width="${width}" height="${height}" class="temp-sparkline">`;

    const isLight = document.documentElement.dataset.theme === 'light';
    const axisColor = isLight ? 'rgba(0,0,0,0.3)' : 'rgba(255,255,255,0.3)';
    const textColor = isLight ? 'rgba(0,0,0,0.6)' : 'rgba(255,255,255,0.6)';

    // Guide Rails & Labels
    [axisMin, axisMid, axisMax].forEach(level => {
        const yPos = getY(level);
        svg += `
            <text x="5" y="${yPos + 4}" font-size="10" fill="${textColor}" font-family="sans-serif">${level}°</text>
            <line x1="${margin.left}" y1="${yPos}" x2="${width - margin.right}" y2="${yPos}" 
                  stroke="${axisColor}" stroke-dasharray="2" />
        `;
    });

    // Min/Max Lines
    [
        { val: minTemp, label: 'lowest' },
        { val: maxTemp, label: 'highest' }
    ].forEach(item => {
        if (item.val == null || item.val <= 0) return;
        const yPos = getY(item.val);
        const color = getColor(item.val);
        svg += `
            <line x1="${margin.left}" y1="${yPos}" x2="${width - margin.right}" y2="${yPos}" 
                  stroke="${color}" stroke-opacity="0.5" stroke-width="2.5"
                  data-tooltip="${item.val}°C, ${item.label}" />
        `;
    });

    // Render Dots
    temperaturaArray.forEach((temp, i) => {
        if (temp <= 0) return; // Handle Standby

        const x = getX(i);
        const y = getY(temp);

        // Calculate time based on 24h window (total 1440 mins)

        const minsAgo = Math.floor((maxIndex - i) * (1440 / maxIndex));

        svg += `<circle cx="${x}" cy="${y}" r="3.5" fill="${getColor(temp)}" data-tooltip="${temp}°C, ${formatAgoMins(minsAgo)}"></circle>`;
    });

    svg += `</svg>`;

    // 5. Inject into DOM
    container.innerHTML = svg;
}

/**
 * Renders a stacked histogram for scrub history.
 * @param {string} containerId - The ID of the div to fill.
 * @param {Object} history - The scrub history object from API.
 */
export function renderScrubHistory(containerId, history) {
    const container = document.getElementById(containerId);
    if (!container || !history || !history.points) return;

    const width = container.clientWidth;
    const height = 150; // Fixed vertical size, match it with CSS scrub-history-container

    const margin = { top: 20, right: 10, bottom: 30, left: 35 };
    const chartWidth = width - margin.left - margin.right;
    const chartHeight = height - margin.top - margin.bottom;

    const yMax = history.y_axis_high || 100;
    const xMin = history.x_axis_low;
    const xMax = history.x_axis_high;

    const getY = (val) => chartHeight - (val / yMax * chartHeight) + margin.top;
    const count = history.points.length;
    const getX = (index) => {
        // Points are uniformly spaced in time, oldest first. Position by index,
        // not by 'ago', because 'ago' is rounded to whole days and repeats
        // when the history spans fewer days than there are points.
        if (count <= 1) return margin.left + chartWidth / 2;
        // Shift range so bars are fully to the right of the Y axis
        const availableWidth = chartWidth - barWidth;
        return index / (count - 1) * availableWidth + margin.left + barWidth / 2;
    };

    const barWidth = history.points.length > 1 ? (chartWidth / history.points.length) * 0.8 : 20;

    let svg = `<svg width="${width}" height="${height}" class="scrub-history">`;

    const isLight = document.documentElement.dataset.theme === 'light';
    const gridColor = isLight ? 'rgba(0,0,0,0.1)' : 'rgba(255,255,255,0.1)';
    const axisColor = isLight ? 'rgba(0,0,0,0.4)' : 'rgba(255,255,255,0.4)';
    const textColor = isLight ? 'rgba(0,0,0,0.6)' : 'rgba(255,255,255,0.6)';

    // Horizontal grid lines every 5%
    for (let i = 5; i <= yMax; i += 5) {
        const yPos = getY(i);
        svg += `
            <line x1="${margin.left}" y1="${yPos}" x2="${width - margin.right}" y2="${yPos}" 
                  stroke="${gridColor}" stroke-dasharray="4" />
        `;
    }

    // Horizontal grid lines every 1%
    for (let i = 1; i <= yMax; i += 1) {
        const yPos = getY(i);
        if (i % 5 != 0)
            svg += `
            <line x1="${margin.left}" y1="${yPos}" x2="${width - margin.right}" y2="${yPos}" 
                  stroke="${gridColor}" stroke-dasharray="2" opacity="0.5" />
        `;
    }


    // Draw Axes
    svg += `
        <line x1="${margin.left}" y1="${margin.top}" x2="${margin.left}" y2="${height - margin.bottom}" stroke="${axisColor}" stroke-width="1" />
        <line x1="${margin.left}" y1="${height - margin.bottom}" x2="${width - margin.right}" y2="${height - margin.bottom}" stroke="${axisColor}" stroke-width="1" />
    `;

    // Y Axis High Label
    svg += `<text x="${margin.left - 5}" y="${getY(yMax) + 4}" font-size="12" fill="${textColor}" text-anchor="end" font-family="sans-serif" font-weight="bold">${Math.floor(yMax)}%</text>`;

    // X Axis Labels
    svg += `
        <text x="${margin.left}" y="${height - 10}" font-size="12" fill="${textColor}" text-anchor="start" font-family="sans-serif" font-weight="bold">${xMin}</text>
        <text x="${margin.left + chartWidth / 2}" y="${height - 10}" font-size="12" fill="${textColor}" text-anchor="middle" font-family="sans-serif" font-weight="bold">days ago</text>
        <text x="${margin.left + chartWidth}" y="${height - 10}" font-size="12" fill="${textColor}" text-anchor="end" font-family="sans-serif" font-weight="bold">${xMax}</text>
    `;

    // Render Bars
    history.points.forEach((p, i) => {
        // If both are 0, the prompt says "do try to draw the bar". 
        // We'll proceed but it will have 0 height unless we force it.
        // Usually "do try" means don't skip the logic.

        const x = getX(i) - barWidth / 2;

        const hScrubbed = (p.scrubbed / yMax) * chartHeight;
        const hNew = (p.new / yMax) * chartHeight;

        const yScrubbed = chartHeight - hScrubbed + margin.top;
        const yNew = chartHeight - hScrubbed - hNew + margin.top;

        if (p.scrubbed > 0) {
            svg += `<rect x="${x}" y="${yScrubbed}" width="${barWidth}" height="${hScrubbed}" fill="#10b981" stroke="rgba(0,0,0,0.5)" stroke-width="1" data-tooltip="${p.scrubbed.toFixed(1)}% scrub, ${formatAgoDays(p.ago)}"></rect>`;
        }
        if (p.new > 0) {
            svg += `<rect x="${x}" y="${yNew}" width="${barWidth}" height="${hNew}" fill="#3b82f6" stroke="rgba(0,0,0,0.5)" stroke-width="1" data-tooltip="${p.new.toFixed(1)}% sync, ${formatAgoDays(p.ago)}"></rect>`;
        }
    });

    svg += `</svg>`;
    container.innerHTML = svg;
}

const renderSystemCard = (system) => {
    if (!system) return '';

    const totalMem = system.memory_total_bytes || 0;
    const freeMem = system.memory_free_bytes || 0;
    const usedMem = totalMem - freeMem;
    const memPercent = totalMem > 0 ? (usedMem / totalMem * 100) : 0;

    return `
        <div class="card">
            <h3>System</h3>
            <div class="property-list">
                 <div class="property-row">
                    <div class="property-label">Uptime</div>
                    <div class="property-value">${formatSeconds(system.uptime_seconds)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Memory</div>
                    <div class="property-value">
                        <div class="flex justify-between text-xs mb-1">
                            <span>${formatMemorySize(usedMem, totalMem)} / ${formatMemorySize(totalMem)}</span>
                            <span>${system.is_ecc ? '(ECC)' : ''}</span>
                        </div>
                        <div class="progress-container system-progress">
                            <div class="progress-bar" data-style-width="${memPercent}%"></div>
                        </div>
                    </div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Hostname</div>
                    <div class="property-value text-sm">${escHtml(system.hostname)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">OS</div>
                    <div class="property-value text-sm">${escHtml(system.os_distribution)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Kernel</div>
                    <div class="property-value text-sm font-mono">${escHtml(system.os_kernel_version)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">CPU</div>
                    <div class="property-value text-xs">${escHtml(system.cpu_model)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Board</div>
                    <div class="property-value text-xs">${escHtml(system.motherboard) || 'Unknown'}</div>
                 </div>
            </div>
        </div>
    `;
};

const formatFullCommand = (t) => {
    return t.high_command ? `${t.high_command} ${t.command}` : t.command;
};

/* --- Dashboard --- */
export const renderDashboard = (arrayInfo, activity, systemInfo) => {
    const pulseAt = arrayInfo.pulse?.current_at;
    // 1. Hero: Activity
    let heroHtml = '';
    const active = activity && activity.status !== 'terminated' && activity.status !== 'signaled' && activity.status !== 'canceled';

    if (active) {
        heroHtml = `
            <div class="grid-1">
            <div class="card glow">
                <div class="flex justify-between items-center mb-4">
                    <div>
                        <h3>ACTIVE: ${escHtml(formatFullCommand(activity).toUpperCase())}</h3>
                        <div class="text-sm text-muted">Started: ${formatFullTime(activity.started_at, pulseAt)}</div>
                    </div>
                    <div>${statusBadge(activity)}</div>
                </div>
                
                ${activity.status === 'processing' ? `
                <div class="progress-container">
                    <div class="progress-bar" data-style-width="${activity.progress || 0}%"></div>
                </div>
                <div class="flex justify-between text-sm mb-4">
                    <span>${activity.progress || 0}% Complete</span>
                    <span>ETA: ${formatSeconds(activity.eta_seconds)}</span>
                </div>

                <div class="flex item-center gap-8 mb-4">
                    <div><span class="text-muted block text-xs">Speed</span><span class="font-bold"> ${activity.speed_mbs || 0} MB/s</span></div>
                    <div><span class="text-muted block text-xs">Processed</span><span class="font-bold"> ${formatDiskSize(activity.size_done_bytes || 0)}</span></div>
                    <div><span class="text-muted block text-xs">CPU</span><span class="font-bold"> ${activity.cpu_usage || 0}%</span></div>
                </div>
                ` : ''}

                <div class="log-window">
                    <div class="text-xs text-muted mb-2">LIVE MESSAGES</div>
                    ${(activity.messages || []).map(m => {
            if (m.level === 'verbose') return '';
            const isError = m.level === 'error' || m.level === 'fatal';
            const colorClass = isError ? 'text-red' : 'text-sky';
            const typeBadge = m.type === 'hardware' ? `<span class="badge badge-red text-[10px] mr-1">HARDWARE FAILURE</span>` : '';
            return `<div class="log-line ${colorClass}">${typeBadge} ${escHtml(m.text)}</div>`;
        }).join('')}
                </div>
            </div>
            </div>
        `;
    } else {
        // Show Last Activity
        const last = activity;
        let updateHtml = '';
        const getMajorMinor = (v) => {
            const m = (v || '').match(/^(\d+)\.(\d+)/);
            return m ? `${m[1]}.${m[2]}` : v;
        };
        let daemonUpdate = false;
        let engineUpdate = false;
        if (arrayInfo.latest_daemon_version && arrayInfo.daemon_version) {
            if (getVersionScore(arrayInfo.daemon_version) < getVersionScore(arrayInfo.latest_daemon_version)) {
                daemonUpdate = true;
            }
        }
        if (arrayInfo.latest_engine_version && arrayInfo.engine_version) {
            if (getVersionScore(arrayInfo.engine_version) < getVersionScore(arrayInfo.latest_engine_version)) {
                engineUpdate = true;
            }
        }
        if (daemonUpdate || engineUpdate) {
            updateHtml = `<a href="https://www.snapraid.it/download" target="_blank" rel="noopener noreferrer" class="badge badge-yellow">NEW VERSION AVAILABLE</a>`;
        }
        heroHtml = `
            <div class="grid-1">
            <div class="card">
                <div class="flex justify-between items-center mb-4">
                    <h3 style="margin-bottom: 0;">System Idle</h3>
                    ${updateHtml}
                </div>
                <p class="text-muted text-sm mb-4">Last task finished execution.</p>
                ${last ? `
                    <div class="flex flex-wrap items-center gap-4 text-sm">
                        <span class="font-bold text-sky">${escHtml(formatFullCommand(last).toUpperCase())}</span>
                        <span class="flex items-center gap-2">${healthBadge(last.health)}${statusBadge(last)}</span>
                        <span class="flex flex-wrap gap-4">
                            <span class="text-muted">${formatDuration(last.started_at, last.finished_at)} duration</span>
                            <span class="text-muted">Ended: ${formatFullTime(last.finished_at, pulseAt)}</span>
                        </span>
                    </div>
                ` : '<p class="text-muted">No history available.</p>'}
            </div>
            </div>
        `;
    }

    // 2. Array Summary Card
    const hasUsage = arrayInfo.total_space_bytes != null && arrayInfo.free_space_bytes != null;
    const totalSpace = arrayInfo.total_space_bytes || 0;
    const freeSpace = arrayInfo.free_space_bytes || 0;
    const usedSpace = totalSpace - freeSpace;
    const percentUsed = totalSpace > 0 ? (usedSpace / totalSpace * 100) : 0;

    const parityLabels = [
        '', 'SINGLE PARITY', 'DOUBLE PARITY', 'TRIPLE PARITY',
        'QUAD PARITY', 'PENTA PARITY', 'HEXA PARITY'
    ];
    let parityColor = 'yellow'; // default to gold
    if (arrayInfo.parity_disks_count === 1)
        parityColor = 'purple';
    else if (arrayInfo.parity_disks_count === 2)
        parityColor = 'blue';

    const parityBadgeHtml = arrayInfo.parity_disks_count > 0
        ? badge(parityLabels[arrayInfo.parity_disks_count] || `${arrayInfo.parity_disks_count}-LEVEL PARITY`, parityColor)
        : '';

    const arrayStatusHtml = `
        <div class="card">
            <div class="flex gap-4 justify-between items-center mb-4">
                <h3>Array</h3>
                <div class="flex gap-2 items-center mb-4">${healthBadge(arrayInfo.health)} ${parityBadgeHtml}</div>
            </div>

            <div class="mb-6">
                <div class="flex justify-between text-sm mb-2">
                    <span class="text-muted">Storage Usage</span>
                    ${hasUsage ? `
                    <span class="font-mono">${formatDiskSize(usedSpace, totalSpace)} / ${formatDiskSize(totalSpace)}</span>
                </div>
                <div class="progress-container">
                    <div class="progress-bar" data-style-width="${percentUsed}%"></div>
                </div>
                <div class="text-right text-xs text-muted">
                    ${formatDiskSize(freeSpace)} free
                </div>
                    ` : `
                    <span>${healthBadge('pending')}</span>
                </div>
                    `}
            </div>

            <div class="property-list">
                <div class="property-row">
                    <div class="property-label">Bad</div>
                    <div class="property-value ${arrayInfo.blocks_bad > 0 ? 'text-red' : 'text-emerald'}">
                        ${arrayInfo.blocks_bad != null ? arrayInfo.blocks_bad : healthBadge('pending')}<span class="text-xs text-muted ml-2">
                        blocks${arrayInfo.blocks_bad > 0 ? ` (${formatDiskSize(arrayInfo.blocks_bad * arrayInfo.block_size_bytes * arrayInfo.parity_disks_count)})` : ''}
                        </span>
                    </div>
                </div>
                <div class="property-row">
                    <div class="property-label">Unsynced</div>
                    <div class="property-value ${arrayInfo.blocks_unsynced > 0 ? 'text-yellow' : 'text-emerald'}">
                        ${arrayInfo.blocks_unsynced != null ? arrayInfo.blocks_unsynced : healthBadge('pending')}<span class="text-xs text-muted ml-2">
                        blocks${arrayInfo.blocks_unsynced > 0 ? ` (${formatDiskSize(arrayInfo.blocks_unsynced * arrayInfo.block_size_bytes * arrayInfo.parity_disks_count)})` : ''}
                        </span>
                    </div>
                </div>
                ${arrayInfo.failure_probability != null ? `
                <div class="property-row">
                    <div class="property-label">Failure Probability</div>
                    <div class="property-value text-sky">${(arrayInfo.failure_probability * 100).toFixed(0)}%<span class="text-xs text-muted ml-2">per year</span></div>
                </div>
                ` : ''}
                <div class="property-row">
                    <div class="property-label">Scrubbed</div>
                    <div class="property-value text-sky">
                        ${arrayInfo.blocks_count && arrayInfo.blocks_unscrubbed != null ? (100 * (1 - arrayInfo.blocks_unscrubbed / arrayInfo.blocks_count)).toFixed(0) + '%' : healthBadge('pending')}
                    </div>
                </div>
                <div class="property-row">
                    <div class="property-label">Total Files</div>
                    <div class="property-value text-sky">${arrayInfo.files_count != null ? arrayInfo.files_count : healthBadge('pending')}</div>
                </div>
            </div>
        </div>
    `;

    const formatVersionWithUpdate = (current, latest) => {
        if (!current) return healthBadge('pending');
        if (!latest) return escHtml(current);

        const currentScore = getVersionScore(current);
        const latestScore = getVersionScore(latest);

        if (currentScore < latestScore) {
            return `${escHtml(current)} <a href="https://www.snapraid.it/download" target="_blank" rel="noopener noreferrer" class="badge badge-yellow ml-2 whitespace-nowrap">NEW ${escHtml(latest)}</a>`;
        }

        return `${escHtml(current)} <span class="text-emerald text-xs ml-2 whitespace-nowrap">up to date</span>`;
    };

    const configHtml = `
        <div class="card">
            <h3>Configuration</h3>
            <div class="property-list">
                 <div class="property-row">
                    <div class="property-label">Daemon</div>
                    <div class="property-value">${formatVersionWithUpdate(arrayInfo.daemon_version, arrayInfo.latest_daemon_version)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Config</div>
                    <div class="property-value font-mono text-xs">${escHtml(arrayInfo.daemon_conf)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Engine</div>
                    <div class="property-value">${formatVersionWithUpdate(arrayInfo.engine_version, arrayInfo.latest_engine_version)}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Config</div>
                    <div class="property-value font-mono text-xs">${arrayInfo.engine_conf ? escHtml(arrayInfo.engine_conf) : healthBadge('pending')}</div>
                 </div>
                 <div class="property-row">
                    <div class="property-label">Content</div>
                    <div class="property-value font-mono text-xs">${arrayInfo.engine_content ? escHtml(arrayInfo.engine_content) : healthBadge('pending')}</div>
                 </div>
            </div>
        </div>
    `;

    const maintenanceHtml = arrayInfo.scrub_history ? `
        <div class="card">
            <h3>Maintenance</h3>
           
            <div class="mt-4 mb-4 pt-4 border-t border-subtle">
                <div class="flex items-center gap-4">
                    <label class="switch switch-sm">
                        <input type="checkbox" data-action="hold-off" ${arrayInfo.hold_off ? 'checked' : ''}>
                        <span class="slider"></span>
                    </label>
                    <label class="text-muted mb-0 cursor-pointer font-bold text-sm">Hold Off Next Maintenance</label>
                </div>
                <div class="text-xs text-muted mt-1">Skip the next scheduled maintenance. It will automatically reset after the skip occurs.</div>
            </div>

            <div id="scrub-history-graph" class="scrub-history-container"></div>

            <div class="property-list">
                <div class="property-row">
                    <div class="property-label">Oldest</div>
                    <div class="property-value text-sky">
                        ${arrayInfo.scrub_history.x_axis_low > 0 ? arrayInfo.scrub_history.x_axis_low : 0}<span class="text-xs text-muted ml-2">days ago</span>
                    </div>
                </div>
                <div class="property-row">
                    <div class="property-label">Median</div>
                    <div class="property-value text-sky">
                        ${arrayInfo.scrub_history.x_axis_median > 0 ? arrayInfo.scrub_history.x_axis_median : 0}<span class="text-xs text-muted ml-2">days ago</span>
                    </div>
                </div>
            </div>
        </div>
    ` : '';

    const summaryHtml = `
        <div class="grid-2">
            ${arrayStatusHtml}
            ${maintenanceHtml}
            ${renderSystemCard(systemInfo)}
            ${configHtml}
        </div>
    `;

    return `
        <div class="fade-in">
            ${heroHtml}
            ${summaryHtml}
        </div>
    `;
};

/* --- Differences --- */
export const renderDifferences = (arrayInfo) => {
    const diffColorMap = {
        added: 'text-emerald',
        removed: 'text-red',
        updated: 'text-amber',
        moved: 'text-sky',
        copied: 'text-emerald',
        relocated: 'text-sky',
        restored: 'text-emerald',
        equal: 'text-muted'
    };

    const diffFilesRows = (arrayInfo.diffs || []).map(d => {
        const colorClass = diffColorMap[d.change] || 'text-muted';
        const isRemoved = d.change === 'removed';
        return `
            <tr>
                <td class="text-xs font-bold ${colorClass}">${escHtml(d.change.toUpperCase())}</td>
                <td class="text-xs font-mono">${escHtml(d.disk)}</td>
                <td class="text-xs break-all">
                    <div class="flex justify-between items-center">
                        <span>${escHtml(d.path)}</span>
                        ${isRemoved ? `<button class="btn btn-primary btn-sm ml-2" data-tooltip="Restore only this specific deleted file" data-action="undelete" data-disk="${escAttr(d.disk)}" data-path="${escAttr(d.path)}">Undelete</button>` : ''}
                    </div>
                </td>
            </tr>
        `;
    }).join('');

    return `
        <div class="fade-in">
            <div class="card">
                <div class="mb-4">
                    <h3>Change Summary</h3>
                    <div class="text-sm text-muted mt-2">
                        The changes since the last sync. They will be cleared once the next maintenance cycle completes.
                    </div>
                    <div class="text-sm text-muted">Last updated: ${formatFullTime(arrayInfo.last_diff_at, arrayInfo.pulse?.current_at)}</div>
                </div>
                <div class="property-list">
                    <div class="property-row">
                        <div class="property-label">Equal</div>
                        <div class="property-value">${arrayInfo.diff_equal != null ? arrayInfo.diff_equal : healthBadge('pending')}</div>
                    </div>
                    ${arrayInfo.diff_restored > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Restored</div>
                        <div class="property-value text-emerald">${arrayInfo.diff_restored}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_added > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Added</div>
                        <div class="property-value text-emerald">${arrayInfo.diff_added}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_removed > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Removed</div>
                        <div class="property-value text-red">${arrayInfo.diff_removed}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_updated > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Updated</div>
                        <div class="property-value text-amber">${arrayInfo.diff_updated}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_moved > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Moved</div>
                        <div class="property-value text-sky">${arrayInfo.diff_moved}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_copied > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Copied</div>
                        <div class="property-value text-emerald">${arrayInfo.diff_copied}</div>
                    </div>` : ''}
                    ${arrayInfo.diff_relocated > 0 ? `
                    <div class="property-row">
                        <div class="property-label">Relocated</div>
                        <div class="property-value text-sky">${arrayInfo.diff_relocated}</div>
                    </div>` : ''}
                </div>

                <h4 class="text-xs font-bold text-muted uppercase mb-2">Changed Files</h4>
                <div class="overflow-x-auto">
                    <table class="data-table dense">
                        <thead>
                            <tr>
                                <th class="w-80">Change</th>
                                <th class="w-100">Disk</th>
                                <th>Path</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${diffFilesRows || '<tr><td colspan="3" class="text-muted p-4">No file changes recorded</td></tr>'}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    `;
};

/* --- Disks --- */
const renderDiskCard = (disk, type, pulseAt) => {
    const borderClass = type === 'parity' ? 'card-border-purple' : type === 'data' ? 'card-border-blue' : 'card-border-grey';

    const hasUsage = disk.total_space_bytes != null && disk.free_space_bytes != null;
    const totalSpace = disk.total_space_bytes || 0;
    const freeSpace = disk.free_space_bytes || 0;
    const usedSpace = totalSpace - freeSpace;
    const percentUsed = totalSpace > 0 ? (usedSpace / totalSpace * 100) : 0;

    /*
     * Same rule as the daemon DEGRADED check: the filesystem at the configured path differs from the
     * one recorded at the last sync. Extra disks are skipped because their stored UUID may belong to a previous role.
     * The devices shown are the ones currently at the path, that may not be the original array disk.
     * The possible causes are explained by the health reason in the banner, so the card keeps only this fact.
     */
    const changedPaths = type === 'extra' ? [] : disk.splits.filter(s => s.uuid && s.stored_uuid && s.uuid !== s.stored_uuid).map(s => s.path);
    const changedHtml = changedPaths.length === 0 ? '' : `
            <div class="health-banner degraded">
                <div class="health-banner-title">Filesystem changed since last sync</div>
                <div class="text-sm">
                    ${changedPaths.map(p => `<div class="font-mono">${escHtml(p)}</div>`).join('')}
                    Any device shown below is the one currently at this path, not necessarily the disk used at the last sync.
                </div>
            </div>
    `;

    const devicesHtml = disk.devices.map(dev => {
        const smartIssues = [];
        if (disk.transient_error_io > 0)
            smartIssues.push(`transient_input_output_errors: ${disk.transient_error_io}`);
        if (disk.transient_error_data > 0)
            smartIssues.push(`transient_silent_errors: ${disk.transient_error_data}`);
        if (disk.error_io > 0 && !disk.error_io_ignored)
            smartIssues.push(`input_output_errors: ${disk.error_io} ${formatHistory(disk.error_io, disk.error_io_history, pulseAt)}`);
        if (disk.error_data > 0 && !disk.error_data_ignored)
            smartIssues.push(`silent_errors: ${disk.error_data} ${formatHistory(disk.error_data, disk.error_data_history, pulseAt)}`);
        if (dev.error_medium > 0 && !dev.error_medium_ignored)
            smartIssues.push(`medium_errors: ${dev.error_medium} ${formatHistory(dev.error_medium, dev.error_medium_history, pulseAt)}`);
        if (dev.error_protocol > 0 && !dev.error_protocol_ignored)
            smartIssues.push(`protocol_errors: ${dev.error_protocol} ${formatHistory(dev.error_protocol, dev.error_protocol_history, pulseAt)}`);
        if (dev.smart) {
            if (dev.smart.attributes) {
                dev.smart.attributes.forEach(attr => {
                    if (attr.ignored && attr.when_failed !== 'now') return;
                    if (attr.critical && attr.measure === 'count' && attr.raw !== 0) {
                        let label = `${escHtml(attr.name.toLowerCase())}: raw ${attr.raw} ${formatHistory(attr.raw, attr.raw_history, pulseAt)}`;
                        smartIssues.push(label);
                    }
                    if (attr.when_failed === 'now' || (attr.type === 'prefail' && attr.norm_history?.prev !== undefined && attr.norm_history?.prev !== null)) {
                        let label = `${escHtml(attr.name.toLowerCase())}: norm ${attr.norm} ${formatHistory(attr.norm, attr.norm_history, pulseAt)}`;
                        smartIssues.push(label);
                    }
                });
            }
        }
        
        let smartStatusText = 'SMART PENDING';
        let smartStatusKey = 'pending';

        if (dev.smart?.measured_at) {
            smartStatusText = 'SMART PASSED';
            smartStatusKey = 'passed';
        }
        if (dev.smart?.failing) {
            smartStatusText = 'SMART FAILING';
            smartStatusKey = 'failing';
        } else if (dev.smart?.prefail) {
            smartStatusText = 'SMART PREFAIL';
            smartStatusKey = 'prefail';
        } else if (dev.smart?.prefail_logged) {
            smartStatusText = 'SMART PASSED (but PREFAIL logged)';
            smartStatusKey = 'prefail-logged';
        } else if (dev.smart?.error_logged) {
            smartStatusText = 'SMART PASSED (but ERROR logged)';
            smartStatusKey = 'error-logged';
        } else if (dev.smart?.selftest_error_logged) {
            smartStatusText = 'SMART PASSED (but SELFTEST error)';
            smartStatusKey = 'selftest-error-logged';
        } else if (disk.error_io > 0 || disk.error_data > 0 || dev.error_medium > 0 || dev.error_protocol > 0) {
            smartStatusText = 'SMART PASSED (but ERROR recorded)';
            smartStatusKey = 'error-recorded';
        }

        let smartStatus = `<span class="smart-status" data-status="${smartStatusKey}">${smartStatusText}</span>`;
        if (smartIssues.length > 0) smartStatus += `<div class="text-amber text-xs">${smartIssues.join('<br>')}</div>`;

        const temp = dev.smart?.temperature_celsius;
        const tempStatus = dev.smart?.temperature_status;
        const tempClass = tempStatus === 'danger' ? 'text-red font-bold' : (tempStatus === 'critical' ? 'text-orange font-bold' : (tempStatus === 'warning' ? 'text-yellow font-bold' : ''));
        const powerClass = tempStatus === 'danger' ? 'active-red' : (tempStatus === 'critical' ? 'active-orange' : (tempStatus === 'warning' ? 'active-yellow' : 'active-cyan'));
        const tempStr = temp != null ? `${temp}°C` : '? °C';
        let tempTime = '';
        if (dev.smart?.measured_at)
            tempTime = '(' + formatRelativeTime(dev.smart?.measured_at, pulseAt) + ')';

        let sparklinePlaceholder = '';
        if (dev.temp_history_24h) {
            const safeId = dev.node.replace(/[^a-z0-9]/gi, '-');
            sparklinePlaceholder = `<div id="sparkline-${safeId}" class="temp-sparkline-row temp-sparkline-container"></div>`;
        }

        const powerOnYears = dev.smart?.power_on_hours ? ` (${(dev.smart.power_on_hours / (24 * 365)).toFixed(1)} years)` : '';
        let failureProb = '';
        if (dev.failure_probability != null) {
            failureProb = (dev.failure_probability * 100).toFixed(0) + '% Fail Prob';
        } else if (dev.wear_level != null) {
            failureProb = dev.wear_level + '% Wear';
        }

        let interfaceString = '';
        if (dev.interface != null)
            interfaceString = dev.interface;
        if (interfaceString == 'SATA') {
            if (dev.rotational >= 1)
               interfaceString = 'HDD';
            if (dev.rotational === 0)
                interfaceString = 'SSD';
        }
        let modelString = '';
        if (dev.model != null)
            modelString = dev.model;
        if (modelString.includes(interfaceString))
            interfaceString = '';

        return `
            <div class="mt-2 border text-sm">
                <div class="flex justify-between items-center mb-1">
                     <span class="font-mono text-sm font-bold text-sky truncate min-w-0">${escHtml(dev.serial) || 'Unknown serial'}</span>
                     <div class="flex items-center gap-2 flex-shrink-0">${badge(dev.power === 'active' ? 'on' : 'off', dev.power === 'active' ? powerClass : 'blue')} ${healthBadge(dev.health)}</div>
                </div>
                <div class="text-xs text-muted mb-2">${escHtml(interfaceString)} ${escHtml(modelString)}${powerOnYears}</div>
                
                <div class="flex gap-4 mb-2 temp-sparkline-row items-center">
                    <div class="flex-shrink-0 whitespace-nowrap text-xs text-muted">
                         <div><span class="${dev.power === 'active' ? tempClass : ''}">${tempStr}</span> <span class="text-muted ml-1">${tempTime}</span></div>
                         <div class="text-muted mt-1">
                            ${failureProb}
                         </div>
                    </div>
                    <div class="flex-1 h-full min-w-0">
                        ${sparklinePlaceholder}
                    </div>
                </div>

                <div class="smart-clickable mt-2" data-action="smart-details" data-node="${escHtml(dev.node)}">
                    ${smartStatus}
                </div>
            </div>
        `;
    }).join('');

    return `
        <div class="card card-disk ${borderClass}">
            <div class="flex justify-between items-center mb-2">
                <h4 class="font-bold text-lg">${escHtml(disk.name)}</h4>
                ${healthBadge(disk.health)}
            </div>

            ${changedHtml}

            <div class="mb-1 flex justify-between text-xs">
                <span class="text-muted">Storage Usage</span>
                ${hasUsage ? `
                <span>${formatDiskSize(usedSpace, totalSpace)} / ${formatDiskSize(totalSpace)}</span>
            </div>
            <div class="progress-container mb-4">
                <div class="progress-bar" data-style-width="${percentUsed}%"></div>
            </div>
                ` : `
                <span>${healthBadge('pending')}</span>
            </div>
                `}

            ${devicesHtml || '<p class="text-xs text-muted mt-2">No physical device</p>'}
        </div>
    `;
};

export const renderDisks = (data) => {
    const pulseAt = data.pulse?.current_at;
    return `
        <div class="grid-fill-2 mb-8">
          ${data.data_disks.map(d => renderDiskCard(d, 'data', pulseAt)).join('')}
          ${data.parity_disks.map(d => renderDiskCard(d, 'parity', pulseAt)).join('')}
          ${data.extra_disks.map(d => renderDiskCard(d, 'extra', pulseAt)).join('')}
        </div>
    `;
};

/* --- Tasks --- */
export const renderTasks = (data, hidePeriodic, openTaskNumbers = []) => {
    const { active, pending, history } = data;
    const pulseAt = data.pulse?.current_at;

    const filteredHistory = hidePeriodic
        ? history.filter(t => t.high_command !== 'suspend_idle')
        : history;

    const queueRows = pending.length ? pending.map(t => `
        <tr>
            <td class="font-mono text-muted">#${t.number}</td>
            <td class="font-bold text-sky">${escHtml(formatFullCommand(t))}</td>
            <td>${statusBadge(t)}</td>
            <td class="text-muted">${formatFullTime(t.scheduled_at, pulseAt)}</td>
        </tr>
    `).join('') : `<tr><td colspan="4" class="text-muted p-4">No tasks in queue</td></tr>`;

    const activeRows = active.length ? active.map(t => {
        const now = new Date();
        const duration = t.started_at ? formatDuration(t.started_at, now) : '-';

        return `
            <tr>
                <td class="font-mono text-muted">#${t.number}</td>
                <td class="font-bold text-sky">${escHtml(formatFullCommand(t))}</td>
                <td>${statusBadge(t)}</td>
                <td class="text-muted">${formatFullTime(t.started_at, pulseAt)}</td>
                <td class="text-muted">${duration}</td>
            </tr>
        `;
    }).join('') : `<tr><td colspan="5" class="text-muted p-4">No active tasks</td></tr>`;

    const historyRows = filteredHistory.length ? filteredHistory.map(t => {
        let exitStatus = '';
        if (t.status === 'terminated' && t.exit_code !== 0) {
            exitStatus = `<div class="text-yellow mb-1">Exit Code: ${t.exit_code}</div>`;
        } else if (t.status === 'signaled') {
            exitStatus = `<div class="text-red mb-1">Exit Signal: ${escHtml(formatSignal(t.exit_sig))}</div>`;
        }

        let healthColor = 'text-muted';
        if (t.health === 'failing') {
            healthColor = 'text-red';
        } else if (t.health === 'prefail') {
            healthColor = 'text-yellow';
        } else if (t.health === 'corrupt') {
            healthColor = 'text-purple';
        }

        const messages = t.messages || [];
        const fatalMessages = messages.filter(m => m.level === 'fatal');
        const otherMessages = messages.filter(m => m.level !== 'fatal');

        return `
        <tr>
            <td class="font-mono text-muted">#${t.number}</td>
            <td class="font-bold text-sky">${escHtml(formatFullCommand(t))}</td>
            <td>${healthBadge(t.health)}</td>
            <td>${statusBadge(t)}</td>
            <td class="text-muted text-xs">${formatFullTime(t.started_at, pulseAt)}</td>
            <td class="text-muted text-xs">${formatDuration(t.started_at, t.finished_at)}</td>
            <td>
                <button class="btn btn-secondary btn-xs" data-tooltip="View execution logs and exit status"
                    data-action="toggle-log" data-target="task-details-${t.number}">
                    Details
                </button>
            </td>
        </tr>
        <tr id="task-details-${t.number}" class="${openTaskNumbers.includes(t.number) ? '' : 'hidden'}">
            <td colspan="7">
                <div class="task-history-log text-xs font-mono p-4">
                     ${exitStatus}
                     ${fatalMessages.map(m => {
                         const typeBadge = m.type === 'hardware' ? `<span class="badge badge-red text-[10px] mr-1">HARDWARE FAILURE</span>` : '';
                         return `<div class="text-red break-all mb-1 font-mono">${typeBadge} ${escHtml(m.text)}</div>`;
                     }).join('')}
                     ${t.health_reason ? `<div class="${healthColor} mb-1">${healthBadge(t.health)}: ${escHtml(t.health_reason)}</div>` : ''}
                      ${t.log_file && t.log_file !== 'N/A' ? `
                      <div class="text-muted mb-2">
                         <span class="font-bold">Log File: ${escHtml(t.log_file)}</span>
                      </div>
                      ` : ''}
                     <div class="overflow-x-auto">
                        ${otherMessages.length > 0
                ? otherMessages.map(m => {
                    const isError = m.level === 'error';
                    const colorClass = isError ? 'text-red' : m.level === 'verbose' ? 'text-muted' : 'text-sky';
                    const typeBadge = m.type === 'hardware' ? `<span class="badge badge-red text-[10px] mr-1">HARDWARE FAILURE</span>` : '';
                    return `<div class="${colorClass} break-all mb-1 font-mono">${typeBadge} ${escHtml(m.text)}</div>`;
                }).join('')
                : (t.report_output ? '' : '<div class="text-sky">No logged messages.</div>')}
                        ${t.report_output ? `
                        <div class="font-mono text-sky whitespace-pre-wrap">${escHtml(t.report_output)}</div>
                        ` : ''}
                     </div>
                </div>
            </td>
        </tr>
    `;
    }).join('') : `<tr><td colspan="7" class="text-muted p-4">No tasks in history</td></tr>`;

    return `
        <div class="grid-1">
        <div class="card">
            <h3 class="flex items-center gap-2">
                Queue
                <span class="badge badge-grey text-xs ml-auto">${pending.length}</span>
            </h3>
            <div class="overflow-x-auto">
                <table class="data-table dense">
                    <thead><tr><th class="w-50">ID</th><th>Command</th><th>Status</th><th>Scheduled</th></tr></thead>
                    <tbody>${queueRows}</tbody>
                </table>
            </div>
        </div>
        </div>

        <div class="grid-1">
        <div class="card">
            <h3 class="flex items-center gap-2">
                Active
                <span class="badge badge-grey text-xs ml-auto">${active.length}</span>
            </h3>
            <div class="overflow-x-auto">
                <table class="data-table dense">
                    <thead><tr><th class="w-50">ID</th><th>Command</th><th>Status</th><th>Started</th><th>Duration</th></tr></thead>
                    <tbody>${activeRows}</tbody>
                </table>
            </div>
        </div>
        </div>

        <div class="grid-1">
        <div class="card">
            <div class="flex items-center justify-between mb-4">
                <h3 class="flex items-center gap-2">
                    History
                    <span class="badge badge-grey text-xs">${filteredHistory.length}</span>
                </h3>
                <label class="text-xs font-normal text-muted flex items-center gap-2 cursor-pointer">
                    <label class="switch switch-sm">
                        <input type="checkbox" data-action="toggle-periodic" ${hidePeriodic ? 'checked' : ''}>
                        <span class="slider"></span>
                    </label>
                    Hide system tasks
                </label>
            </div>
             <div class="overflow-x-auto">
                <table class="data-table dense history-table">
                    <thead><tr><th class="w-50">ID</th><th>Cmd</th><th>Health</th><th>Result</th><th>Started</th><th>Duration</th><th class="w-60">Details</th></tr></thead>
                    <tbody>${historyRows}</tbody>
                </table>
            </div>
        </div>
        </div>
    `;
};

/* --- Settings --- */
export const renderSettings = (config) => {
    const fullAccess = config.config_full_access !== false;
    const boolField = (key, label, desc = "", disabled = false, extra = "") => `
        <div class="form-group ${disabled ? 'disabled-control' : ''}">
            <div class="flex items-center gap-4">
                <label class="switch">
                    <input type="checkbox" id="${key}" name="${key}" ${config[key] ? 'checked' : ''} ${disabled ? 'disabled' : ''} ${extra}>
                    <span class="slider"></span>
                </label>
                <label for="${key}" class="mb-0 ${disabled ? '' : 'cursor-pointer'} font-bold">${label}</label>
            </div>
            ${desc ? `<div class="text-xs text-muted mt-1">${desc}</div>` : ''}
        </div>
    `;

    const inputField = (key, label, type = "text", desc = "", disabled = false, extra = "", cls = "") => `
        <div class="form-group ${disabled ? 'disabled-control' : ''} ${cls}">
            <label for="${key}">${label}</label>
            ${desc ? `<div class="text-xs text-muted mb-2">${desc}</div>` : ''}
            <input type="${type}" id="${key}" name="${key}" class="form-control" value="${escAttr(config[key])}" ${disabled ? 'disabled' : ''} ${extra}>
            
        </div>
    `;

    const selectField = (key, label, options, desc = "", disabled = false, extra = "") => `
        <div class="form-group ${disabled ? 'disabled-control' : ''}">
            <label for="${key}">${label}</label>
            ${desc ? `<div class="text-xs text-muted mb-2">${desc}</div>` : ''}
            <select id="${key}" name="${key}" class="form-control" ${disabled ? 'disabled' : ''} ${extra}>
                ${options.map(opt => `<option value="${escAttr(opt)}" ${config[key] === opt ? 'selected' : ''}>${opt}</option>`).join('')}
            </select>
        </div>
    `;

    const logLevels = ['critical', 'error', 'warning', 'info'];

    return `
        ${!fullAccess ? `
        <div class="restricted-banner">
            <div class="restricted-banner-title">
                Restricted Access Mode
            </div>
            Security-sensitive settings (scripts, commands, users) are read-only because <code>net_config_full_access</code> is disabled.
            Edit <code>snapraidd.conf</code> manually to change these values.
        </div>
        ` : ''}
        <form id="settings-form">
            <!-- Automation -->
            <div class="grid-3">
            <div class="card">
                <h3>Automation</h3>
                ${inputField('maintenance_schedule', 'Maintenance Schedule', 'text', 'Schedule maintenance times (e.g., 02:00) or days (e.g., Mon 03:00, Wed 02:00). Separate multiple entries with commas. Leave blank to disable.')}
                ${inputField('scrub_percentage', 'Scrub Percentage', 'text', 'The percentage of the array to be verified for data integrity after each successful sync (e.g., enter 5 for 5% or 1.5 for 1.5%). Set to 0 to disable scrub.', false, 'inputmode="decimal"')}
                ${inputField('scrub_older_than', 'Scrub Older Than (days)', 'text', 'Only scrubs data blocks that haven\'t been verified within this many days.', false, 'inputmode="numeric"')}
                ${boolField('touch_zero_subseconds', 'Touch Zero Subseconds', 'Update timestamps lacking sub-second precision to accurately identify moved or renamed files.')}
            </div>

            <!-- Data Integrity -->
            <div class="card">
                <h3>Data Integrity</h3>
                ${inputField('sync_threshold_deletes', 'Deletes Threshold', 'text', 'If the number of deletions reaches or exceeds this value, the sync will not start to prevent accidental mass data loss. Set to 0 to disable.', false, 'inputmode="numeric"')}
                ${inputField('sync_threshold_updates', 'Updates Threshold', 'text', 'If the number of updates reaches or exceeds this value, the sync will not start to prevent unintended mass changes. Set to 0 to disable.', false, 'inputmode="numeric"')}
                ${boolField('sync_prehash', 'Safety Pre-hash', 'Pre-calculates hashes before syncing to verify them during the process. This provides a second read pass to catch silent data errors and faulty memory corruption.')}
                ${boolField('sync_prevent_truncations', 'Prevent File Truncations', 'Stops the synchronization if files that previously contained data are now empty. Prevent parity updates when data may have been accidentally cleared.')}
            </div>

            <!-- Monitor -->
            <div class="card">
                <h3>Monitor</h3>
                ${boolField('check_updates', 'Check for Updates', 'Periodically checks for a new version of the daemon and engine.')}
                ${inputField('probe_interval_minutes', 'Probe Interval (mins)', 'text', 'Determines how often the daemon collects health data from disks that are currently spinning. Set to 0 to disable.', false, 'inputmode="numeric"')}
                ${inputField('spindown_idle_minutes', 'Data & Parity Spindown Timeout (mins)', 'text', 'Puts these disks into standby after inactivity. Enter one value for both, or two comma-separated values for data and parity (e.g., 15, 30). Set to 0 to disable.')}
            </div>
            </div>

            <!-- Notifications -->
            <div class="grid-1">
            <div class="card">
                <h3>Notifications</h3>
              
                <h4 class="font-bold mb-3 mt-1">Syslog</h4>
                <div class="form-row">
                     ${boolField('notify_syslog_enabled', 'Enable Syslog', 'Sends daemon activity and task status messages to the operating system\'s standard system log')}
                     ${selectField('notify_syslog_level', 'Log Level', logLevels, 'The minimum task severity required to trigger a system log entry.')}
                </div>

                <h4 class="font-bold mb-3">Heartbeat</h4>
                <div class="form-row">
                    ${inputField('notify_heartbeat', 'Heartbeat Command On Success', 'text', 'A custom command (like a URL ping) triggered only after successful maintenance to verify the server is alive.', !fullAccess)}
                </div>
                <h4 class="font-bold mb-3">Start</h4>
                <div class="form-row">
                    ${inputField('notify_start', 'Start Command', 'text', 'The command used to notify the start of a high-level task like maintenance.', !fullAccess)}
                </div>
                <h4 class="font-bold mb-3">Result</h4>
                <div class="form-row">
                    ${boolField('notify_differences', 'Include Differences', 'Includes a detailed list of all detected file changes in the report before the synchronization starts.')}
                    ${selectField('notify_result_level', 'Log Level', logLevels, 'The minimum task severity required to trigger the result notification command.', !fullAccess)}
                </div>                
                <div class="form-row mt-2">
                    ${inputField('notify_result', 'Result Command', 'text', 'The command used to deliver the full task report via email or push notification services.', !fullAccess)}
                </div>
                <div class="mt-2 text-sm">
                    ${inputField('notify_run_as_user', 'Run Notification As User', 'text', 'The system user account responsible for executing heartbeat pings and notification commands.', !fullAccess, '', 'w-1-2')}
                </div>
            </div>
            </div>
            
            <!-- Hook -->
            <div class="grid-1">
            <div class="card">
                <h3>Hook</h3>
                ${inputField('hook_script', 'Hook Script', 'text', 'The absolute path to a custom script to trigger custom logic for various daemon events.', !fullAccess)}
                ${inputField('hook_docker_pause', 'Docker Containers to Pause', 'text', 'Names or IDs of Docker containers to pause during task execution (e.g., plex, transmission).', !fullAccess)}
                ${inputField('hook_run_as_user', 'Run Hook Script As User', 'text', 'The specific system user account used to execute your custom hook script.', !fullAccess)}
            </div>
            </div>
        </form>
    `;
};

/* --- Recovery --- */
export const renderRecovery = (arrayInfo) => {
    const fixes = arrayInfo.fixes || [];
    const fixFilesRows = fixes.length ? fixes.map(f => {
        const result = (f && f.result) ? f.result : 'unknown';
        const isRecovered = result === 'recovered';
        const colorClass = isRecovered ? 'text-emerald' : 'text-red';
        return `
            <tr>
                <td class="text-xs font-bold ${colorClass}">${escHtml(result.toUpperCase())}</td>
                <td class="text-xs font-mono">${escHtml(f?.disk)}</td>
                <td class="text-xs break-all">${escHtml(f?.path)}</td>
            </tr>
        `;
    }).join('') : `<tr><td colspan="3" class="text-muted p-4">No recent recovery history</td></tr>`;

    return `
        <div class="fade-in">
             <div class="grid-2">
                <!-- Undelete Card -->
                <div class="card">
                    <h3 class="flex items-center gap-2">
                        Undelete Files
                    </h3>
                    <p class="text-sm text-muted mb-4">
                        Recover accidentally deleted files. Enter file path patterns/globbing (e.g. *.mp4), one per line.
                    </p>
                    <textarea id="undelete-patterns" class="form-control mb-4 font-mono text-sm" rows="5" placeholder="*.mp4&#10;family_docs/*&#10;lost_file.txt"></textarea>
                    <button class="btn btn-primary" data-tooltip="Undelete the specified file patterns in all disks" data-action="undelete-batch">
                        Undelete Files
                    </button>
                </div>

                <!-- Silent Errors Card -->
                <div class="card">
                     <h3 class="flex items-center gap-2">
                        Silent Data Errors
                    </h3>
                    <p class="text-sm text-muted mb-4">
                        Detect and heal silent data corruption using parity information.
                    </p>
                    <div class="property-list">
                        <div class="property-row">
                            <div class="property-label">Bad</div>
                            <div class="property-value ${arrayInfo.blocks_bad > 0 ? 'text-red' : 'text-emerald'}">${arrayInfo.blocks_bad != null ? arrayInfo.blocks_bad : healthBadge('pending')}</div>
                        </div>
                    </div>
                    
                    <button class="btn ${arrayInfo.blocks_bad > 0 ? 'btn-danger' : 'btn-disabled'}" 
                            data-tooltip="Repair silent data corruption on all data disks"
                            data-action="${arrayInfo.blocks_bad > 0 ? 'heal' : ''}"
                            ${arrayInfo.blocks_bad === 0 ? 'disabled' : ''}>
                        Heal Silent Errors
                    </button>
                    ${arrayInfo.blocks_bad === 0 ? '<p class="text-xs text-muted mt-2">No silent errors detected. Array is healthy.</p>' : ''}
                </div>
            </div>

            <!-- Recovery Summary -->
            <div class="card">
                <div class="mb-4">
                     <h3>Recovery Summary</h3>
                     <div class="text-sm text-muted mt-2">
                        The fixes since the last sync. They will be cleared once the next maintenance cycle completes.
                     </div>
                     <div class="text-sm text-muted mt-1">Last updated: ${arrayInfo.last_fix_at ? formatFullTime(arrayInfo.last_fix_at, arrayInfo.pulse?.current_at) : formatFullTime(arrayInfo.last_sync_at, arrayInfo.pulse?.current_at)}</div>
                </div>
                
                 <div class="property-list">
                    <div class="property-row">
                        <div class="property-label">Fixed</div>
                        <div class="property-value text-emerald">${arrayInfo.fix_recovered || 0}</div>
                    </div>
                    <div class="property-row">
                        <div class="property-label">Lost</div>
                        <div class="property-value text-red">${arrayInfo.fix_unrecoverable || 0}</div>
                    </div>
                </div>

                <h4 class="text-xs font-bold text-muted uppercase mb-2 mt-6">Processed Files</h4>
                <div class="overflow-x-auto">
                    <table class="data-table dense">
                        <thead>
                            <tr>
                                <th class="w-100">Status</th>
                                <th class="w-100">Disk</th>
                                <th>Path</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${fixFilesRows}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    `;
};

export const renderHealthBanner = (state) => {
    if (!state)
        return '';
    let title = '';
    if (state.health === 'prefail')
        title = 'WARNING: ARRAY PREFAIL';
    else if (state.health === 'failing')
        title = 'CRITICAL: ARRAY FAILING';
    else if (state.health === 'degraded')
        title = 'WARNING: ARRAY DEGRADED';
    else if (state.health === 'corrupt')
        title = 'WARNING: ARRAY CORRUPTED';
    else if (state.health === 'pending')
        title = 'Array state pending';
    else
        return '';

    return `
        <div class="health-banner ${state.health}">
            <div class="health-banner-title">
                ${title}
            </div>
            <div class="text-sm">
                System health is currently <strong>${escHtml(state.health.toUpperCase())}</strong>.
                ${state.health_reason ? `<div class="health-banner-reason">${escHtml(state.health_reason)}</div>` : ''}
            </div>
        </div>
    `;
};

