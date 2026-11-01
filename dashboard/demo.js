/**
 * XRL-IDARS — Live Intrusion Detection & Autonomous Response Demonstration Logic
 * Orchestrates genuine Scapy packet capture, flow processing, TreeSHAP, and DQN advisory response.
 */

let pollInterval = null;
let selectedFlowId = null;
let cachedDetections = [];
const explanationCache = new Map();

// Initialize on page load
document.addEventListener('DOMContentLoaded', () => {
  startPolling();
});

function toggleArch() {
  const body = document.getElementById('arch-body');
  const txt = document.getElementById('arch-toggle-text');
  if (!body || !txt) return;
  if (body.style.display === 'none') {
    body.style.display = 'block';
    txt.textContent = '▾ Collapse Architecture';
  } else {
    body.style.display = 'none';
    txt.textContent = '▸ Expand Architecture';
  }
}

function startPolling() {
  if (pollInterval) clearInterval(pollInterval);
  pollInterval = setInterval(pollDemoStatus, 750);
  pollDemoStatus();
}

async function pollDemoStatus() {
  try {
    const res = await fetch('/api/demo/status');
    if (!res.ok) return;
    const data = await res.json();
    renderUI(data);
  } catch (err) {
    console.debug('Polling /api/demo/status error:', err);
  }
}

function renderUI(data) {
  if (!data) return;

  // 1. Status Badges
  const badgeStatus = document.getElementById('badge-capture-status');
  if (badgeStatus) {
    badgeStatus.textContent = data.capture_status || 'STOPPED';
    badgeStatus.className = 'status-badge ' + (data.capture_status ? data.capture_status.toLowerCase() : 'stopped');
  }

  const badgeMode = document.getElementById('badge-mode') || document.getElementById('badge-capture-mode');
  if (badgeMode) {
    badgeMode.textContent = data.mode || 'ISOLATED LAB';
  }

  // Button disabled states
  const isRunning = (data.capture_status === 'RUNNING');
  const btnStart = document.getElementById('btn-start') || document.getElementById('btn-start-monitoring');
  const btnStop = document.getElementById('btn-stop') || document.getElementById('btn-stop-monitoring');
  const btnLaunch = document.getElementById('btn-launch-sim');
  const btnStopSim = document.getElementById('btn-stop-sim');

  if (btnStart) btnStart.disabled = isRunning;
  if (btnStop) btnStop.disabled = !isRunning;
  if (btnLaunch) btnLaunch.disabled = !isRunning || (data.simulation && data.simulation.active);
  if (btnStopSim) btnStopSim.disabled = !(data.simulation && data.simulation.active);

  // 2. Metric Cards
  if (data.metrics) {
    const pEl = document.getElementById('cnt-packets');
    const fEl = document.getElementById('cnt-flows');
    const tEl = document.getElementById('cnt-threats');
    const aEl = document.getElementById('cnt-alerts');

    if (pEl) pEl.textContent = Number(data.metrics.packets_captured || 0).toLocaleString();
    if (fEl) fEl.textContent = Number(data.metrics.flows_processed || 0).toLocaleString();
    if (tEl) tEl.textContent = Number(data.metrics.threats_detected || 0).toLocaleString();
    if (aEl) aEl.textContent = Number(data.metrics.active_alerts || 0).toLocaleString();
  }

  // 3. Traffic Table
  renderTrafficTable(data.traffic || []);

  // 4. Detection Table
  renderDetectionTable(data.detections || []);

  // 5. Response Panel & Firewall State
  if (data.response) {
    const isBlocked = Boolean(data.response.is_blocked || (data.firewall && data.firewall.is_attacker_blocked));
    const activeRules = (data.firewall && data.firewall.active_rules) || [];
    const activeRule = activeRules.find(r => r.source_ip === '10.200.1.2') || activeRules[0];

    const fwBadge = document.getElementById('fw-badge');
    const fwDrops = document.getElementById('fw-drops');
    const fwRuleId = document.getElementById('fw-rule-id');
    const fwTtl = document.getElementById('fw-ttl');

    if (isBlocked && activeRule) {
      if (fwBadge) {
        fwBadge.textContent = '🚨 ISOLATED / BLOCKED';
        fwBadge.className = 'badge badge-attack';
      }
      if (fwDrops) fwDrops.textContent = (activeRule.packets_blocked || 0) + ' pkts';
      if (fwRuleId) fwRuleId.textContent = activeRule.rule_id || 'LAB-FW-BLOCK';
      if (fwTtl) fwTtl.textContent = (activeRule.remaining_seconds != null ? Math.round(activeRule.remaining_seconds) : 30) + 's';
    } else {
      if (fwBadge) {
        fwBadge.textContent = '🟢 TRAFFIC PERMITTED';
        fwBadge.className = 'badge badge-benign';
      }
      if (fwDrops) fwDrops.textContent = '0 pkts';
      if (fwRuleId) fwRuleId.textContent = 'None';
      if (fwTtl) fwTtl.textContent = '—';
    }
  }

  // Render passive WiFi devices
  renderDemoDevices(data);

  // 6. Latency Percentiles
  if (data.latency && data.latency.total_ms) {
    const p50 = document.getElementById('lat-p50');
    const p95 = document.getElementById('lat-p95');
    const p99 = document.getElementById('lat-p99');

    if (p50) p50.textContent = (data.latency.total_ms.p50 || 0).toFixed(2) + ' ms';
    if (p95) p95.textContent = (data.latency.total_ms.p95 || 0).toFixed(2) + ' ms';
    if (p99) p99.textContent = (data.latency.total_ms.p99 || 0).toFixed(2) + ' ms';
  }

  if (data.throughput) {
    const ppsEl = document.getElementById('tp-pps');
    const fpsEl = document.getElementById('tp-fps');
    if (ppsEl) ppsEl.textContent = (data.throughput.packets_per_second || 0).toFixed(1);
    if (fpsEl) fpsEl.textContent = (data.throughput.flows_per_second || 0).toFixed(1);
  }

  // 7. Event Timeline
  renderTimeline(data.events || []);

  // 8. Auto-select latest flow for Explainability if none selected
  if (!selectedFlowId && data.detections && data.detections.length > 0) {
    selectFlow(data.detections[0].flow_id);
  }
}

function renderTrafficTable(traffic) {
  const tbody = document.getElementById('tbody-traffic');
  if (!tbody) return;

  if (!traffic || traffic.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-dim); padding: 20px;">Awaiting packet stream. Click "Start Monitoring" or launch a scenario.</td></tr>`;
    return;
  }

  tbody.innerHTML = traffic.slice(0, 15).map(item => {
    const timeStr = item.timestamp ? item.timestamp.split('T')[1].split('.')[0] : '--';
    return `
      <tr>
        <td class="mono" style="font-size: 0.72rem; color: var(--text-dim);">${escapeHtml(timeStr)}</td>
        <td><strong>#${Number(item.flow_id || 0)}</strong></td>
        <td><span class="badge badge-none">${escapeHtml(item.protocol || 'TCP')}</span></td>
        <td class="mono" style="font-size: 0.72rem;">${escapeHtml(item.src_endpoint || '')} → ${escapeHtml(item.dst_endpoint || '')}</td>
        <td class="mono">${Number(item.packet_count || 0)}</td>
        <td class="mono">${Number(item.duration_ms || 0).toFixed(1)} ms</td>
      </tr>
    `;
  }).join('');
}

function renderDetectionTable(detections) {
  cachedDetections = detections || [];
  const tbody = document.getElementById('tbody-detection');
  if (!tbody) return;

  if (!detections || detections.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-dim); padding: 24px;">Awaiting completed flow evaluations...</td></tr>`;
    return;
  }

  tbody.innerHTML = detections.slice(0, 20).map(d => {
    const isAttack = (d.result === 'ATTACK');
    const resBadge = isAttack ? '<span class="badge badge-attack">ATTACK</span>' : '<span class="badge badge-benign">BENIGN</span>';

    let srcBadge = '<span class="badge badge-none">NONE</span>';
    if (d.detection_source === 'RULE') srcBadge = '<span class="badge badge-rule">RULE</span>';
    else if (d.detection_source === 'HYBRID') srcBadge = '<span class="badge badge-hybrid">HYBRID</span>';
    else if (d.detection_source && (d.detection_source.includes('XGB') || d.detection_source.includes('RF'))) srcBadge = '<span class="badge badge-rf">XGBOOST</span>';

    const rulesStr = (d.rule_matches && d.rule_matches.length > 0) ? d.rule_matches.join(', ') : 'None';
    const isSelected = (selectedFlowId === d.flow_id);

    // DQN Proposed Action badge
    const dqnAction = d.dqn_action || 'ALLOW';
    let dqnClass = 'badge-benign';
    if (dqnAction === 'ISOLATE') dqnClass = 'badge-attack';
    else if (dqnAction === 'RATE_LIMIT' || dqnAction === 'ALERT') dqnClass = 'badge-amber';
    const dqnBadge = `<span class="badge ${dqnClass}">${escapeHtml(dqnAction)}</span>`;

    // Safety Gate status badge
    let gateStatus = d.enforced_action || 'ALLOW';
    let gateClass = 'badge-benign';
    if (d.safety_override) {
      gateClass = 'badge-amber';
      gateStatus = 'OVERRIDDEN';
    } else if (gateStatus === 'ISOLATE' || gateStatus.includes('BLOCK')) {
      gateClass = 'badge-attack';
      gateStatus = 'ISOLATED';
    }
    const gateBadge = `<span class="badge ${gateClass}">${escapeHtml(gateStatus)}</span>`;

    return `
      <tr class="clickable ${isSelected ? 'selected' : ''}" onclick="selectFlow(${Number(d.flow_id)})">
        <td><strong>#${Number(d.flow_id)}</strong></td>
        <td>${resBadge}</td>
        <td>${srcBadge}</td>
        <td class="mono"><strong>${(Number(d.attack_score || 0) * 100).toFixed(1)}%</strong></td>
        <td>${dqnBadge}</td>
        <td>${gateBadge}</td>
        <td style="font-size: 0.72rem; color: var(--text-muted);">${escapeHtml(rulesStr)}</td>
      </tr>
    `;
  }).join('');
}

function renderTimeline(events) {
  const container = document.getElementById('timeline-list');
  if (!container) return;

  if (!events || events.length === 0) {
    container.innerHTML = `<div style="text-align: center; color: var(--text-dim); padding: 14px;">No events recorded. Start monitoring to begin event logging.</div>`;
    return;
  }

  container.innerHTML = events.slice(0, 30).map(ev => {
    const timeStr = ev.timestamp ? ev.timestamp.split('T')[1].split('.')[0] : '--';
    let cls = '';
    if (ev.type && ev.type.includes('ALERT')) cls = 'alert';
    else if (ev.type && ev.type.includes('RULE')) cls = 'rule';
    else if (ev.type && ev.type.includes('DQN')) cls = 'dqn';

    return `
      <div class="timeline-item ${cls}">
        <span class="timeline-time">${escapeHtml(timeStr)}</span>
        <span class="timeline-src">${escapeHtml(ev.source || 'SYS')}</span>
        <span class="timeline-msg">${escapeHtml(ev.message || '')}</span>
      </div>
    `;
  }).join('');
}

// Select a flow and populate the SOC Incident Decision Card
async function selectFlow(flowId) {
  selectedFlowId = Number(flowId);
  const targetFlow = cachedDetections.find(d => Number(d.flow_id) === selectedFlowId);

  // Update header badges
  const flowBadge = document.getElementById('card-flow-badge');
  if (flowBadge) flowBadge.textContent = 'FLOW #' + selectedFlowId;

  const endpEl = document.getElementById('card-endpoints-subtitle');
  if (endpEl && targetFlow) {
    endpEl.textContent = `${targetFlow.src_endpoint || '10.200.1.2'} → ${targetFlow.dst_endpoint || '10.200.1.3'}`;
  }

  const cardVerdict = document.getElementById('card-verdict-pill');
  if (cardVerdict && targetFlow) {
    const isAttack = (targetFlow.result === 'ATTACK');
    cardVerdict.innerHTML = isAttack
      ? '<span class="badge badge-attack" style="font-size: 0.74rem; padding: 2px 8px;">🚨 ATTACK VERDICT</span>'
      : '<span class="badge badge-benign" style="font-size: 0.74rem; padding: 2px 8px;">🟢 BENIGN FLOW</span>';
  }

  // Point 1: Detection Verdict
  const rfScoreEl = document.getElementById('soc-rf-score');
  if (rfScoreEl && targetFlow) {
    const pct = (Number(targetFlow.attack_score || targetFlow.rf_score || 0) * 100).toFixed(1);
    rfScoreEl.textContent = pct + '%';
    rfScoreEl.style.color = Number(pct) >= 50 ? 'var(--status-red)' : 'var(--status-green)';
  }

  const ruleMatchesEl = document.getElementById('soc-rule-matches');
  if (ruleMatchesEl && targetFlow) {
    const rMatches = (targetFlow.rule_matches && targetFlow.rule_matches.length > 0)
      ? targetFlow.rule_matches.join(', ')
      : 'None (Clean RFC Compliance)';
    ruleMatchesEl.textContent = rMatches;
  }

  // Point 3: DQN Proposed Action
  const dqnActionEl = document.getElementById('resp-dqn-action');
  if (dqnActionEl && targetFlow) {
    dqnActionEl.textContent = targetFlow.dqn_action || 'ALLOW';
    dqnActionEl.style.color = (targetFlow.dqn_action === 'ISOLATE') ? 'var(--status-red)' : ((targetFlow.dqn_action === 'RATE_LIMIT' || targetFlow.dqn_action === 'ALERT') ? 'var(--status-amber)' : 'var(--accent)');
  }

  const causalEl = document.getElementById('soc-causal-state');
  if (causalEl && targetFlow) {
    const st = Number(targetFlow.attack_score || 0).toFixed(2);
    causalEl.textContent = `[Sₜ=${st}, ΔSₜ=0.00, N=1, a=ALLOW, c=1.0, v=0]`;
  }

  // Point 4: Safety Gate
  const enfEl = document.getElementById('resp-enforced-action');
  if (enfEl && targetFlow) {
    enfEl.textContent = targetFlow.enforced_action || 'ALLOW (Permitted)';
    enfEl.style.color = (targetFlow.enforced_action === 'ISOLATE' || (targetFlow.enforced_action && targetFlow.enforced_action.includes('BLOCK'))) ? 'var(--status-red)' : 'var(--status-green)';
  }

  const gwStatusEl = document.getElementById('inv-gw-status');
  if (gwStatusEl && targetFlow) {
    if (targetFlow.safety_override) {
      gwStatusEl.textContent = 'TRIPPED: Critical Gateway Protected';
      gwStatusEl.style.color = 'var(--status-amber)';
    } else {
      gwStatusEl.textContent = 'PASS (Target is Standard Host)';
      gwStatusEl.style.color = 'var(--status-green)';
    }
  }

  // Re-render table selection highlight
  renderDetectionTable(cachedDetections);

  // TreeSHAP Waterfall Fetch
  const container = document.getElementById('shap-bars-container');
  if (container) {
    container.innerHTML = `<div style="text-align: center; color: var(--text-dim); padding: 18px 8px; font-size: 0.74rem;">Computing exact TreeSHAP attribution for Flow #${selectedFlowId}...</div>`;
  }

  if (explanationCache.has(selectedFlowId)) {
    renderShapExplanation(explanationCache.get(selectedFlowId));
    return;
  }

  try {
    // Try authoritative CSV / live flow explanation endpoint first
    const resCsv = await fetch('/api/csv/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ flow_id: selectedFlowId, benchmark: 'cicids2017' })
    });
    if (resCsv.ok) {
      const data = await resCsv.json();
      explanationCache.set(selectedFlowId, data);
      renderShapExplanation(data);
      return;
    }

    const res = await fetch('/api/demo/explain?flow_id=' + selectedFlowId);
    if (res.ok) {
      const demoData = await res.json();
      if (demoData.status === 'ok') {
        explanationCache.set(selectedFlowId, demoData);
        renderShapExplanation(demoData);
        return;
      }
    }
    showShapUnavailable();
  } catch (err) {
    showShapUnavailable();
  }
}

function showShapUnavailable() {
  const container = document.getElementById('shap-bars-container');
  if (container) {
    container.innerHTML = `<div style="text-align: center; color: var(--status-amber); padding: 18px 8px; font-size: 0.74rem; font-weight: 600;">TreeSHAP explanation unavailable for this flow.</div>`;
  }
}

function renderShapExplanation(data) {
  const container = document.getElementById('shap-bars-container');
  if (!container) return;

  const baseValEl = document.getElementById('shap-base-val');
  if (baseValEl && data.base_value !== undefined) {
    baseValEl.textContent = Number(data.base_value).toFixed(3);
  }

  const feats = data.top_features || data.features || [];
  if (!feats || feats.length === 0) {
    showShapUnavailable();
    return;
  }

  // Max absolute attribution for scale
  let maxAttr = 0.0001;
  feats.forEach(f => {
    const a = Math.abs(Number(f.shap_attribution !== undefined ? f.shap_attribution : (f.attribution || 0)));
    if (a > maxAttr) maxAttr = a;
  });

  const barsHtml = feats.slice(0, 6).map(f => {
    const attr = Number(f.shap_attribution !== undefined ? f.shap_attribution : (f.attribution || 0));
    const val = (f.value !== undefined) ? Number(f.value) : 0;
    const isPos = (attr >= 0);
    const widthPct = Math.min(100, Math.round((Math.abs(attr) / maxAttr) * 100));

    const barFill = isPos
      ? `<div class="shap-bar-fill-pos" style="width: ${widthPct}%; margin-left: 0;"></div>`
      : `<div class="shap-bar-fill-neg" style="width: ${widthPct}%; margin-left: auto;"></div>`;

    const sign = isPos ? '+' : '';
    const colorStyle = isPos ? 'color: var(--status-red);' : 'color: var(--accent);';

    return `
      <div class="shap-bar-row">
        <span class="shap-feat-name" title="${escapeHtml(f.feature || '')}">${escapeHtml(f.feature || '')}</span>
        <span class="shap-feat-val">${val.toFixed(1)}</span>
        <div class="shap-bar-track">
          ${barFill}
        </div>
        <span class="shap-attr-val" style="${colorStyle}">${sign}${attr.toFixed(4)}</span>
      </div>
    `;
  }).join('');

  container.innerHTML = barsHtml;
}

// ---------------------------------------------------- User Actions
async function switchMode() {
  const sel = document.getElementById('select-mode');
  if (!sel) return;
  const mode = sel.value;
  try {
    const body = { mode: mode, benchmark: 'cicids2017' };
    if (mode === 'live') {
      body.interface = 'wlo1';
    }
    const res = await fetch('/api/demo/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (data.error) {
      alert('Mode notice: ' + data.error);
    }
    pollDemoStatus();
  } catch (err) {
    console.error('Mode switch failed:', err);
  }
}

async function startMonitoring() {
  try {
    const sel = document.getElementById('select-mode');
    const mode = sel ? sel.value : 'isolated_lab';
    const body = { mode: mode, benchmark: 'cicids2017' };
    if (mode === 'live') {
      body.interface = 'wlo1';
    }
    const res = await fetch('/api/demo/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (data.error) {
      alert('Error starting monitoring: ' + data.error);
    }
    pollDemoStatus();
  } catch (err) {
    alert('Failed to start monitoring: ' + err.message);
  }
}

async function stopMonitoring() {
  try {
    await fetch('/api/demo/stop', { method: 'POST' });
    pollDemoStatus();
  } catch (err) {
    console.error('Stop monitoring failed:', err);
  }
}

async function resetSession() {
  try {
    selectedFlowId = null;
    explanationCache.clear();
    await fetch('/api/demo/reset', { method: 'POST' });
    pollDemoStatus();
  } catch (err) {
    console.error('Reset session failed:', err);
  }
}

async function launchSimulation() {
  const sel = document.getElementById('select-scenario');
  const scId = sel ? sel.value : 'scenario_c_syn_burst';

  try {
    const res = await fetch('/api/demo/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scId, speed: 1.0 })
    });
    const data = await res.json();
    if (data.error) {
      alert('Simulation error: ' + data.error);
    }
    pollDemoStatus();
  } catch (err) {
    alert('Failed to launch simulation: ' + err.message);
  }
}

async function stopSimulation() {
  try {
    await fetch('/api/demo/simulate/stop', { method: 'POST' });
    pollDemoStatus();
  } catch (err) {
    console.error('Stop simulation failed:', err);
  }
}

function exportData(format) {
  window.location.href = '/api/demo/export?format=' + encodeURIComponent(format);
}

// Backward compatibility function required by tests
function startTwoMinuteScenario() {
  startMonitoring().then(() => {
    launchSimulation();
  });
}

async function refreshNetworkDevices() {
  const btn = document.getElementById('btn-refresh-devices');
  if (btn) {
    btn.disabled = true;
    btn.textContent = '⏳ Scanning...';
  }
  try {
    const res = await fetch('/api/live/devices/refresh', { method: 'POST' });
    const data = await res.json();
    renderDemoDevices(data);
  } catch (err) {
    console.error('Failed to refresh network devices:', err);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = '🔄 Refresh';
    }
  }
}

function renderDemoDevices(data) {
  const tbody = document.getElementById('tbody-demo-devices');
  const networkEl = document.getElementById('demo-device-network');
  const badgeEl = document.getElementById('demo-device-count-badge');
  if (!tbody || !networkEl) return;

  const network = data.network || {};
  const parts = [];
  if (network.interface) parts.push("Interface: " + network.interface);
  if (network.ssid) parts.push("SSID: " + network.ssid);
  if (network.gateway_ip) parts.push("Gateway: " + network.gateway_ip);
  if (network.local_ip) parts.push("Host: " + network.local_ip);
  if (network.signal_dbm != null) parts.push(network.signal_dbm + " dBm");
  networkEl.textContent = parts.join(" · ") || "Passive WiFi Discovery (wlo1)";

  const devices = data.devices || [];
  const seenCount = devices.filter(d => d.is_local || d.live_seen || d.state === 'reachable' || d.state === 'delay').length;
  if (badgeEl) {
    badgeEl.textContent = `${devices.length} Devices (${seenCount} Active)`;
  }

  if (devices.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-dim); padding: 16px;">Scanning interface for active devices...</td></tr>`;
    return;
  }

  tbody.innerHTML = devices.map(d => {
    const badges = [];
    if (d.is_local) badges.push('<span class="badge badge-rf">THIS PC</span>');
    if (d.is_gateway) badges.push('<span class="badge badge-rule">GATEWAY ROUTER</span>');
    const label = d.hostname || d.label || (d.is_gateway ? "Gateway Router" : "Local Device");

    const isLocal = Boolean(d.is_local);
    const isActive = isLocal || d.live_seen || d.state === 'reachable' || d.state === 'delay';
    let ageStr = '';
    if (isLocal) {
      ageStr = `<span style="color:#10b981;font-weight:600;">● Active</span> (local host)`;
    } else if (isActive) {
      const timeStr = (d.age_s != null && d.age_s < 5) ? 'now' : Math.round(d.age_s || 0) + 's ago';
      ageStr = `<span style="color:#10b981;font-weight:600;">● Active</span> (${timeStr})`;
    } else {
      const timeStr = d.age_s != null && d.age_s < 3600 ? Math.round(d.age_s) + 's ago' : 'cached';
      ageStr = `<span style="color:var(--text-dim);">○ Cached</span> (${timeStr})`;
    }

    return `
      <tr>
        <td><strong>${escapeHtml(label)}</strong><br>${badges.join(' ')}</td>
        <td class="mono"><strong>${escapeHtml(d.ip || '—')}</strong></td>
        <td class="mono">${escapeHtml(d.mac || '—')}</td>
        <td>${escapeHtml(d.vendor || 'Unknown Vendor')}</td>
        <td>${escapeHtml((d.evidence || []).join(', ') || 'neighbor cache')}</td>
        <td class="mono">${Number(d.packets || 0).toLocaleString()}</td>
        <td class="mono">${ageStr}</td>
      </tr>
    `;
  }).join('');
}

async function blockAttacker(ip = "10.200.1.2") {
  try {
    const res = await fetch("/api/live/block", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_ip: ip, ttl: 30.0, reason: "Manual block from demonstration UI" }),
    });
    const data = await res.json();
    pollDemoStatus();
  } catch (err) {
    alert("Block request failed: " + err.message);
  }
}

async function unblockAttacker(ip = "10.200.1.2") {
  try {
    const res = await fetch("/api/live/unblock", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_ip: ip }),
    });
    const data = await res.json();
    pollDemoStatus();
  } catch (err) {
    alert("Unblock request failed: " + err.message);
  }
}

async function testPingConnectivity() {
  const statusEl = document.getElementById("ping-test-status");
  if (statusEl) {
    statusEl.innerHTML = `<span style="color: var(--accent);">Transmitting ICMP echo probe sequence (10.200.1.2 &rarr; 10.200.1.3)...</span>`;
  }
  try {
    const res = await fetch("/api/demo/ping-test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source_ip: "10.200.1.2", count: 4 }),
    });
    const data = await res.json();
    if (statusEl) {
      if (data.success) {
        statusEl.innerHTML = `<span style="color: var(--status-green); font-weight: 700;">🟢 PING SUCCESS: ${data.packets_delivered}/${data.packets_sent} echo replies received. Connectivity is ACTIVE.</span>`;
      } else {
        statusEl.innerHTML = `<span style="color: var(--status-red); font-weight: 700;">🚨 PING BLOCKED: ${data.packets_dropped}/${data.packets_sent} packets dropped by firewall rule. Attacker is ISOLATED.</span>`;
      }
    }
    pollDemoStatus();
  } catch (err) {
    if (statusEl) statusEl.textContent = "Ping test error: " + err.message;
  }
}

function escapeHtml(str) {
  if (typeof str !== 'string') return String(str || '');
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
