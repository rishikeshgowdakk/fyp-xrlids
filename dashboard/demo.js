/**
 * XRL-IDARS — Production Real-Time SOC Console
 * Zero-latency Server-Sent Events (SSE) push for real NIC packets, streaming
 * micro-window flows, Hybrid ML (XGBoost + RF) + Deterministic Rule Engine,
 * auto-pushed Native TreeSHAP (<1ms), live 6D Causal Dueling DQN Q-values,
 * and Deterministic Safety Shield.
 */

let sseSource = null;
let fallbackPollTimer = null;
let pollInFlight = false;
let selectedFlowId = null;
let pinnedFlowRecord = null;
let userPinnedFlow = false;
let queueFilter = 'all';
let feedPaused = false;
let cachedDetections = [];
let cachedAttackDetections = [];
let uploadedPcapPath = '';
let selectedTargetIp = '';
let lastRenderedAutoExpFlowId = null;
let lastPacketsHtml = '';
let lastTrafficHtml = '';
let lastDetectionsHtml = '';
let lastTimelineHtml = '';
let lastDevicesSig = '';
let lastUiRenderTs = 0;
let pendingUiData = null;
let uiRenderTimer = null;
const explanationCache = new Map();

document.addEventListener('DOMContentLoaded', () => {
  onModeChange();
  loadLiveInterfaces();
  connectLiveStream();
});

function toggleArch() {
  toggleSection('arch-body', 'arch-toggle-text', '▸ Expand Architecture', '▾ Collapse Architecture');
}

function toggleSection(bodyId, toggleTextId, closedLabel = '▸ Expand', openLabel = '▾ Collapse') {
  const body = document.getElementById(bodyId);
  const txt = document.getElementById(toggleTextId);
  if (!body || !txt) return;
  if (body.style.display === 'none') {
    body.style.display = 'block';
    txt.textContent = openLabel;
    if (pendingUiData) {
      if (bodyId === 'packets-body') renderPacketsTable(pendingUiData.recent_packets || []);
      if (bodyId === 'traffic-body') renderTrafficTable(pendingUiData.traffic || []);
    }
  } else {
    body.style.display = 'none';
    txt.textContent = closedLabel;
  }
}

function setQueueFilter(mode) {
  queueFilter = (mode === 'attacks') ? 'attacks' : 'all';
  const btnAtk = document.getElementById('btn-filter-attacks');
  const btnAll = document.getElementById('btn-filter-all');
  if (btnAtk) btnAtk.className = 'btn ' + (queueFilter === 'attacks' ? 'btn-primary' : 'btn-secondary');
  if (btnAll) btnAll.className = 'btn ' + (queueFilter === 'all' ? 'btn-primary' : 'btn-secondary');
  lastDetectionsHtml = '';
  renderDetectionTable(cachedDetections, cachedAttackDetections);
}

function toggleFeedPause() {
  feedPaused = !feedPaused;
  const btn = document.getElementById('btn-pause-feed');
  if (btn) {
    btn.textContent = feedPaused ? '▶ Resume' : '⏸ Pause';
    btn.className = 'btn ' + (feedPaused ? 'btn-primary' : 'btn-secondary');
  }
  if (!feedPaused && pendingUiData) {
    renderUI(pendingUiData);
  }
}

function clearSelectedFlow() {
  selectedFlowId = null;
  pinnedFlowRecord = null;
  userPinnedFlow = false;
  selectedTargetIp = '';
  const clearBtn = document.getElementById('btn-clear-selection');
  if (clearBtn) clearBtn.style.display = 'none';
  const flowBadge = document.getElementById('card-flow-badge');
  if (flowBadge) flowBadge.textContent = 'FLOW #--';
  const endpEl = document.getElementById('card-endpoints-subtitle');
  if (endpEl) endpEl.textContent = 'Select a flow from the queue to inspect decision provenance';
  const cardVerdict = document.getElementById('card-verdict-pill');
  if (cardVerdict) cardVerdict.innerHTML = '<span class="badge badge-none">WAITING</span>';
  const rfScoreEl = document.getElementById('soc-rf-score');
  if (rfScoreEl) { rfScoreEl.textContent = '--'; rfScoreEl.style.color = ''; }
  const ruleMatchesEl = document.getElementById('soc-rule-matches');
  if (ruleMatchesEl) ruleMatchesEl.textContent = 'None';
  const shapContainer = document.getElementById('shap-bars-container');
  if (shapContainer) {
    shapContainer.innerHTML = `<div style="text-align: center; color: var(--text-dim); padding: 18px 8px; font-size: 0.74rem;">Select a flow from the evaluation queue to compute exact local TreeSHAP attributions.</div>`;
  }
  const metaEl = document.getElementById('shap-explainer-meta');
  if (metaEl) metaEl.textContent = '';
  const baseValEl = document.getElementById('shap-base-val');
  if (baseValEl) baseValEl.textContent = '0.500';
  const modelBadgeEl = document.getElementById('soc-model-badge');
  if (modelBadgeEl) {
    modelBadgeEl.textContent = formatModelIdentity(window._lastDetectionEngine || 'hybrid');
  }
  const dqnActionEl = document.getElementById('resp-dqn-action');
  if (dqnActionEl) { dqnActionEl.textContent = 'ALLOW'; dqnActionEl.style.color = 'var(--accent)'; }
  const causalEl = document.getElementById('soc-causal-state');
  if (causalEl) causalEl.textContent = '[Sₜ, ΔSₜ, N_alert, aₜ₋₁, cₜ, vₜ]';
  renderDqnQValues(null);
  const enfEl = document.getElementById('resp-enforced-action');
  if (enfEl) { enfEl.textContent = 'ALLOW (Permitted)'; enfEl.style.color = 'var(--status-green)'; }
  const fwTarget = document.getElementById('fw-target-ip');
  if (fwTarget) fwTarget.textContent = 'Awaiting flow';
  lastDetectionsHtml = '';
  renderDetectionTable(cachedDetections, cachedAttackDetections);
}

function showBanner(message, isError = false) {
  const banner = document.getElementById('live-error-banner');
  if (!banner) return;
  if (!message) {
    banner.style.display = 'none';
    banner.textContent = '';
    return;
  }
  banner.style.display = 'block';
  banner.style.background = isError ? 'var(--status-red-bg)' : 'var(--status-amber-bg)';
  banner.style.borderColor = isError ? 'var(--status-red-border)' : 'var(--status-amber-border)';
  banner.style.color = isError ? '#fecaca' : '#fde68a';
  banner.textContent = message;
}

function setSseBadge(connected, label) {
  const pill = document.getElementById('sse-status-pill');
  if (!pill) return;
  pill.textContent = label;
  pill.className = connected ? 'badge badge-benign' : 'badge badge-amber';
}

function formatModelIdentity(detectionEngine) {
  const eng = String(detectionEngine || 'hybrid').toLowerCase();
  if (eng === 'rules_only') {
    return 'Rules Only — Deterministic Rules';
  }
  if (eng === 'ml_only') {
    return 'ML Only — XGBoost';
  }
  return 'Hybrid — XGBoost + Deterministic Rules';
}

function showShapDisabledRulesOnly() {
  const metaEl = document.getElementById('shap-explainer-meta');
  if (metaEl) metaEl.textContent = 'Disabled in Rules Only mode';
  const baseValEl = document.getElementById('shap-base-val');
  if (baseValEl) baseValEl.textContent = 'N/A';
  const container = document.getElementById('shap-bars-container');
  if (container) {
    container.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 14px 8px; font-size: 0.74rem; font-weight: 600;">TreeSHAP disabled in Rules Only mode (Deterministic Rules Only — No XGBoost model executed).</div>`;
  }
}

function onModeChange() {
  // Backend always captures both Wi-Fi (wlo1) and loopback (lo) in live mode.
}

async function onEngineChange() {
  const engSel = document.getElementById('select-engine');
  const detection_engine = engSel ? engSel.value : 'hybrid';
  window._lastDetectionEngine = detection_engine;
  explanationCache.clear();
  lastDetectionsHtml = '';
  if (detection_engine === 'rules_only') {
    showShapDisabledRulesOnly();
  }
  if (selectedFlowId == null) {
    const modelBadgeEl = document.getElementById('soc-model-badge');
    if (modelBadgeEl) {
      modelBadgeEl.textContent = formatModelIdentity(detection_engine);
    }
  }
  try {
    await fetch('/api/demo/engine', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ detection_engine })
    });
    pollDemoStatus();
  } catch (err) {
    console.debug('Engine switch error:', err);
  }
}

function updateUnifiedBenchmarkStrip(um) {
  if (!um || !um.evaluations) return;
  const comb = um.evaluations.combined_test && um.evaluations.combined_test.xgboost;
  const cic = um.evaluations.cicids2017_test && um.evaluations.cicids2017_test.xgboost;
  const cse = um.evaluations.cse_cic_ids2018_test && um.evaluations.cse_cic_ids2018_test.xgboost;
  const combEl = document.getElementById('bench-unified-combined');
  const cicEl = document.getElementById('bench-unified-cic');
  const cseEl = document.getElementById('bench-unified-cse');
  if (combEl && comb && comb.accuracy != null) {
    combEl.textContent = `${(comb.accuracy * 100).toFixed(2)}% Acc`;
  }
  if (cicEl && cic && cic.accuracy != null) {
    cicEl.textContent = `${(cic.accuracy * 100).toFixed(2)}% Acc`;
  }
  if (cseEl && cse && cse.accuracy != null) {
    cseEl.textContent = `${(cse.accuracy * 100).toFixed(2)}% Acc`;
  }
}

async function uploadCustomPcap(inputEl) {
  const file = inputEl && inputEl.files && inputEl.files[0];
  if (!file) return;
  showBanner(`Uploading ${file.name}...`, false);
  try {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    const b64 = btoa(binary);
    const res = await fetch('/api/demo/upload-pcap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: file.name, data_base64: b64 })
    });
    const data = await res.json();
    if (data.error) {
      showBanner('⚠️ ' + data.error, true);
      return;
    }
    uploadedPcapPath = data.pcap_path || '';
    const badge = document.getElementById('pcap-file-badge');
    if (badge) badge.textContent = data.filename || file.name;
    showBanner(`✅ Loaded PCAP: ${file.name} (${(file.size / 1024).toFixed(1)} KB). Click "▶ Start Monitoring" to replay through the Unified Model.`, false);
  } catch (err) {
    showBanner('⚠️ Failed to upload PCAP: ' + err.message, true);
  } finally {
    if (inputEl) inputEl.value = '';
  }
}

async function loadLiveInterfaces() {
  try {
    const res = await fetch('/api/live/interfaces');
    if (!res.ok) return;
    const data = await res.json();

    const hostPill = document.getElementById('host-ip-pill');
    if (hostPill && data.host_ip) {
      hostPill.textContent = `${data.host_ip} (${data.platform === 'win32' ? 'Windows' : data.platform})`;
    }
    const pcapBadge = document.getElementById('pcap-file-badge');
    if (pcapBadge && data.default_pcap && !uploadedPcapPath) {
      pcapBadge.textContent = data.default_pcap;
    }
    if (data.unified_metrics) {
      updateUnifiedBenchmarkStrip(data.unified_metrics);
    }
    updatePermissionPill(Boolean(data.permissions && data.permissions.raw_socket), data.platform);
  } catch (err) {
    console.debug('Failed to load live interfaces:', err);
  }
}

function updatePermissionPill(hasRawSocket, platform) {
  const permPill = document.getElementById('capture-perm-pill');
  if (!permPill) return;
  if (hasRawSocket) {
    permPill.textContent = 'READY';
    permPill.style.color = 'var(--status-green)';
  } else {
    permPill.textContent = (platform === 'win32') ? 'NEEDS ADMIN' : 'NEEDS SUDO';
    permPill.style.color = 'var(--status-amber)';
  }
}

// ---------------------------------------------------- Zero-Latency SSE Push
function connectLiveStream() {
  if (typeof EventSource === 'undefined') {
    startFallbackPolling();
    return;
  }
  if (sseSource) {
    try { sseSource.close(); } catch (_) { }
  }

  sseSource = new EventSource('/api/live/stream');
  sseSource.addEventListener('open', () => {
    setSseBadge(true, '⚡ LIVE SSE PUSH');
    stopFallbackPolling();
  });
  sseSource.addEventListener('snapshot', (ev) => {
    try {
      const data = JSON.parse(ev.data);
      scheduleRenderUI(data);
    } catch (err) {
      console.debug('SSE snapshot parse error:', err);
    }
  });
  sseSource.addEventListener('error', () => {
    setSseBadge(false, '⟳ RECONNECTING SSE...');
    startFallbackPolling();
  });
}

function startFallbackPolling() {
  if (fallbackPollTimer) return;
  fallbackPollTimer = setInterval(pollDemoStatus, 250);
  pollDemoStatus();
}

function stopFallbackPolling() {
  if (fallbackPollTimer) {
    clearInterval(fallbackPollTimer);
    fallbackPollTimer = null;
  }
}

async function pollDemoStatus() {
  if (pollInFlight) return;
  pollInFlight = true;
  try {
    const res = await fetch('/api/demo/status');
    if (!res.ok) return;
    const data = await res.json();
    renderUI(data);
  } catch (err) {
    console.debug('Polling /api/demo/status error:', err);
  } finally {
    pollInFlight = false;
  }
}

function scheduleRenderUI(data) {
  pendingUiData = data;
  const now = performance.now();
  const elapsed = now - lastUiRenderTs;
  if (elapsed >= 800) {
    lastUiRenderTs = now;
    if (uiRenderTimer) { clearTimeout(uiRenderTimer); uiRenderTimer = null; }
    requestAnimationFrame(() => {
      if (pendingUiData) renderUI(pendingUiData);
    });
  } else if (!uiRenderTimer) {
    uiRenderTimer = setTimeout(() => {
      uiRenderTimer = null;
      lastUiRenderTs = performance.now();
      if (pendingUiData) renderUI(pendingUiData);
    }, 800 - elapsed);
  }
}

function renderUI(data) {
  if (!data) return;

  // 1. Status & Mode Badges
  const badgeStatus = document.getElementById('badge-capture-status');
  if (badgeStatus) {
    badgeStatus.textContent = data.capture_status || 'STOPPED';
    badgeStatus.className = 'status-badge ' + (data.capture_status ? data.capture_status.toLowerCase() : 'stopped');
  }

  const badgeMode = document.getElementById('badge-mode') || document.getElementById('badge-capture-mode');
  if (badgeMode) {
    badgeMode.textContent = data.mode || 'STANDBY (LIVE READY)';
  }

  const engineBadge = document.getElementById('badge-engine-mode');
  if (engineBadge && data.flow_engine_mode) {
    engineBadge.textContent = data.flow_engine_mode === 'STREAMING_MICRO_WINDOW'
      ? 'STREAMING MICRO-WINDOW'
      : 'D-006 COMPLETE FLOW';
  }

  const hostPill = document.getElementById('host-ip-pill');
  if (hostPill && data.host_ip) {
    hostPill.textContent = `${data.host_ip} (${data.platform === 'win32' ? 'Windows' : data.platform})`;
  }

  if (data.permissions) {
    updatePermissionPill(Boolean(data.permissions.raw_socket), data.platform);
  }

  if (data.unified_metrics) {
    updateUnifiedBenchmarkStrip(data.unified_metrics);
  }

  window._lastDetectionEngine = data.detection_engine || 'hybrid';

  const engSel = document.getElementById('select-engine');
  if (engSel && data.detection_engine && document.activeElement !== engSel && engSel.value !== data.detection_engine) {
    engSel.value = data.detection_engine;
  }

  const benchPill = document.getElementById('active-benchmark-pill');
  if (benchPill) {
    benchPill.textContent = formatModelIdentity(window._lastDetectionEngine);
  }

  if (selectedFlowId == null) {
    const idleBadgeEl = document.getElementById('soc-model-badge');
    if (idleBadgeEl) {
      idleBadgeEl.textContent = formatModelIdentity(window._lastDetectionEngine);
    }
    const idleScoreEl = document.getElementById('soc-rf-score');
    if (idleScoreEl && window._lastDetectionEngine === 'rules_only') {
      idleScoreEl.textContent = 'ML: Disabled';
      idleScoreEl.style.color = 'var(--text-muted)';
    } else if (idleScoreEl && idleScoreEl.textContent === 'ML: Disabled' && window._lastDetectionEngine !== 'rules_only') {
      idleScoreEl.textContent = '--';
      idleScoreEl.style.color = '';
    }
    if (window._lastDetectionEngine === 'rules_only') {
      showShapDisabledRulesOnly();
    }
  }

  if (data.error) {
    showBanner(data.error, true);
  }

  // Button disabled states
  const isRunning = (data.capture_status === 'RUNNING');
  const btnStart = document.getElementById('btn-start') || document.getElementById('btn-start-monitoring');
  const btnStop = document.getElementById('btn-stop') || document.getElementById('btn-stop-monitoring');
  if (btnStart) btnStart.disabled = isRunning;
  if (btnStop) btnStop.disabled = !isRunning;

  // 2. Metric Cards
  window._lastEnforcementEnabled = Boolean(data.firewall && data.firewall.enforcement_enabled);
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

  // 3. Live Wire Packets Table (only render DOM when expanded & not paused)
  const pktsBody = document.getElementById('packets-body');
  if (!feedPaused && pktsBody && pktsBody.style.display !== 'none') {
    renderPacketsTable(data.recent_packets || []);
  }

  // 4. Bidirectional Flow Table (only render DOM when expanded & not paused)
  const trafBody = document.getElementById('traffic-body');
  if (!feedPaused && trafBody && trafBody.style.display !== 'none') {
    renderTrafficTable(data.traffic || []);
  }

  // 5. Threat Evaluation Queue (calm, zero-flicker diffed render)
  if (!feedPaused) {
    renderDetectionTable(data.detections || [], data.attack_detections || null);
  }

  // 6. Auto-pushed Native TreeSHAP cache (zero extra round-trip!)
  if (data.latest_explanation && data.latest_explanation.flow_id) {
    explanationCache.set(Number(data.latest_explanation.flow_id), data.latest_explanation);
  }

  // 7. Response / Enforcement Posture
  if (data.response) {
    const activeRules = (data.firewall && data.firewall.active_rules) || [];
    const activeRule = activeRules.find(r => r.source_ip === selectedTargetIp) || activeRules[0];
    const isBlocked = Boolean(activeRule);

    const fwBadge = document.getElementById('fw-badge');
    const fwDrops = document.getElementById('fw-drops');
    const fwRuleId = document.getElementById('fw-rule-id');
    const fwTtl = document.getElementById('fw-ttl');

    if (isBlocked && activeRule) {
      if (fwBadge) {
        fwBadge.textContent = '🚨 ACTIVE MITIGATION';
        fwBadge.className = 'badge badge-attack';
      }
      if (fwDrops) fwDrops.textContent = (activeRule.packets_blocked || 0) + ' pkts';
      if (fwRuleId) fwRuleId.textContent = activeRule.rule_id || 'FW-BLOCK';
      if (fwTtl) fwTtl.textContent = (activeRule.remaining_seconds != null ? Math.round(activeRule.remaining_seconds) : 30) + 's';
    } else {
      if (fwBadge) {
        fwBadge.textContent = '🟢 ADVISORY / SAFETY GATED';
        fwBadge.className = 'badge badge-benign';
      }
      if (fwDrops) fwDrops.textContent = '0 pkts';
      if (fwRuleId) fwRuleId.textContent = 'None';
      if (fwTtl) fwTtl.textContent = '—';
    }
  }

  // 8. Passive LAN/Wi-Fi Device Inventory
  renderDemoDevices(data);

  // 9. Latency & Throughput
  if (data.latency && data.latency.total_ms) {
    const p50 = document.getElementById('lat-p50');
    const p95 = document.getElementById('lat-p95');
    if (p50) p50.textContent = (data.latency.total_ms.p50 || 0).toFixed(2) + ' ms';
    if (p95) p95.textContent = (data.latency.total_ms.p95 || 0).toFixed(2) + ' ms';
  }

  if (data.throughput) {
    const ppsEl = document.getElementById('tp-pps');
    const fpsEl = document.getElementById('tp-fps');
    if (ppsEl) ppsEl.textContent = (data.throughput.packets_per_second || 0).toFixed(1);
    if (fpsEl) fpsEl.textContent = (data.throughput.flows_per_second || 0).toFixed(1);
  }

  // 10. Event Timeline (only redraw on change)
  if (!feedPaused) {
    renderTimeline(data.events || []);
  }

  // 11. Keep SOC Incident Decision Card clean until the user explicitly clicks a flow.
  // If the user has selected a specific flow, only refresh its header if updated.
  if (selectedFlowId != null && data.detections && data.detections.length > 0) {
    const pinned = data.detections.find(d => Number(d.flow_id) === Number(selectedFlowId));
    if (pinned) {
      pinnedFlowRecord = pinned;
      updateDecisionCardHeader(pinned);
    }
  }
}

function renderPacketsTable(packets) {
  const tbody = document.getElementById('tbody-packets');
  if (!tbody) return;

  let html = '';
  if (!packets || packets.length === 0) {
    html = `<tr><td colspan="5" style="text-align: center; color: var(--text-dim); padding: 16px;">Awaiting live wire packets. Click "▶ Start Monitoring" to sniff real network traffic.</td></tr>`;
  } else {
    html = packets.slice(0, 20).map(pkt => {
      const timeStr = pkt.timestamp && pkt.timestamp.includes('T')
        ? pkt.timestamp.split('T')[1].split('+')[0].slice(0, 12)
        : '--';
      const flags = pkt.flags || '-';
      let flagClass = 'badge-none';
      if (flags.includes('RST') || flags === 'SYN') flagClass = 'badge-amber';
      else if (flags.includes('FIN,URG') || flags === 'NONE') flagClass = 'badge-attack';

      return `
        <tr>
          <td class="mono" style="font-size: 0.7rem; color: var(--text-dim);">${escapeHtml(timeStr)}</td>
          <td><span class="badge badge-rf">${escapeHtml(pkt.protocol || 'IP')}</span></td>
          <td><span class="badge ${flagClass}">${escapeHtml(flags)}</span></td>
          <td class="mono" style="font-size: 0.73rem;">${escapeHtml(pkt.src_endpoint || '')} → ${escapeHtml(pkt.dst_endpoint || '')}</td>
          <td class="mono" style="font-size: 0.72rem;">${Number(pkt.length || 0)} B</td>
        </tr>
      `;
    }).join('');
  }
  if (html !== lastPacketsHtml) {
    lastPacketsHtml = html;
    tbody.innerHTML = html;
  }
}

function renderStageBadge(stage) {
  const st = String(stage || 'COMPLETED').toUpperCase();
  if (st === 'FAST_PATH') return '<span class="badge badge-attack" title="Immediate fast-path snapshot (<50ms)">FAST_PATH</span>';
  if (st === 'MID_FLOW') return '<span class="badge badge-amber" title="Active mid-flow micro-window snapshot">MID_FLOW</span>';
  return '<span class="badge badge-none" title="Completed bidirectional flow">COMPLETE</span>';
}

function renderTrafficTable(traffic) {
  const tbody = document.getElementById('tbody-traffic');
  if (!tbody) return;

  let html = '';
  if (!traffic || traffic.length === 0) {
    html = `<tr><td colspan="7" style="text-align: center; color: var(--text-dim); padding: 18px;">Awaiting flow snapshots. Click "▶ Start Monitoring" to begin live analysis.</td></tr>`;
  } else {
    html = traffic.slice(0, 15).map(item => {
      const timeStr = item.timestamp && item.timestamp.includes('T')
        ? item.timestamp.split('T')[1].split('.')[0]
        : '--';
      return `
        <tr class="clickable" onclick="selectFlow(${Number(item.flow_id || 0)}, true)">
          <td class="mono" style="font-size: 0.72rem; color: var(--text-dim);">${escapeHtml(timeStr)}</td>
          <td><strong>#${Number(item.flow_id || 0)}</strong></td>
          <td>${renderStageBadge(item.flow_stage)}</td>
          <td><span class="badge badge-none">${escapeHtml(item.protocol || 'TCP')}</span></td>
          <td class="mono" style="font-size: 0.72rem;">${escapeHtml(item.src_endpoint || '')} → ${escapeHtml(item.dst_endpoint || '')}</td>
          <td class="mono">${Number(item.packet_count || 0)}</td>
          <td class="mono">${Number(item.duration_ms || 0).toFixed(1)} ms</td>
        </tr>
      `;
    }).join('');
  }
  if (html !== lastTrafficHtml) {
    lastTrafficHtml = html;
    tbody.innerHTML = html;
  }
}

function renderDetectionTable(detections, attackDetections = null) {
  cachedDetections = detections || [];
  if (attackDetections !== null) {
    cachedAttackDetections = attackDetections || [];
  }
  const tbody = document.getElementById('tbody-detection');
  if (!tbody) return;

  const visible = (queueFilter === 'attacks')
    ? ((attackDetections !== null || cachedAttackDetections.length > 0)
      ? cachedAttackDetections
      : (detections || []).filter(d => d.result === 'ATTACK'))
    : (detections || []);

  let html = '';
  if (!visible || visible.length === 0) {
    const emptyMsg = (queueFilter === 'attacks')
      ? 'Clean — no threats detected. Monitoring &amp; RL agent running in background (click "All Flows" to inspect benign traffic).'
      : 'Awaiting live flow evaluations...';
    html = `<tr><td colspan="7" style="text-align: center; color: var(--text-dim); padding: 20px;">${emptyMsg}</td></tr>`;
  } else {
    html = visible.slice(0, 85).map(d => {
      const isAttack = (d.result === 'ATTACK');
      const isHysteresis = (d.confirmation_state === 'MONITORING_HYSTERESIS');
      let resBadge = '<span class="badge badge-benign">BENIGN</span>';
      if (isAttack) resBadge = '<span class="badge badge-attack">ATTACK</span>';
      else if (isHysteresis) resBadge = '<span class="badge badge-amber" title="Single transient spike; awaiting hysteresis confirmation">VERIFYING</span>';

      let srcBadge = '<span class="badge badge-none">NONE</span>';
      if (d.detection_source === 'RULE') srcBadge = '<span class="badge badge-rule">RULE</span>';
      else if (d.detection_source === 'HYBRID') srcBadge = '<span class="badge badge-hybrid">HYBRID</span>';
      else if (d.detection_source && (d.detection_source.includes('XGB') || d.detection_source.includes('RF'))) {
        srcBadge = '<span class="badge badge-rf">XGBOOST</span>';
      }

      const rulesStr = (d.rule_matches && d.rule_matches.length > 0) ? d.rule_matches.join(', ') : 'None';
      const isSelected = (Number(selectedFlowId) === Number(d.flow_id));

      const dqnAction = d.dqn_action || 'ALLOW';
      let dqnClass = 'badge-benign';
      if (dqnAction === 'ISOLATE') dqnClass = 'badge-attack';
      else if (dqnAction === 'RATE_LIMIT' || dqnAction === 'ALERT') dqnClass = 'badge-amber';
      const dqnBadge = `<span class="badge ${dqnClass}">${escapeHtml(dqnAction)}</span>`;

      let gateStatus = d.enforced_action || 'ALLOW';
      let gateClass = 'badge-benign';
      if (d.safety_override) {
        gateClass = 'badge-amber';
        gateStatus = `OVERRIDDEN → ${d.enforced_action || 'ALERT'}`;
      } else if (gateStatus === 'ISOLATE' || gateStatus.includes('BLOCK')) {
        gateClass = window._lastEnforcementEnabled ? 'badge-attack' : 'badge-amber';
        gateStatus = window._lastEnforcementEnabled ? 'ISOLATED' : 'ISOLATE (ADVISORY)';
      } else if (gateStatus === 'RATE_LIMIT' || gateStatus === 'ALERT') {
        gateClass = 'badge-amber';
      }
      const gateBadge = `<span class="badge ${gateClass}">${escapeHtml(gateStatus)}</span>`;

      const rowEng = d.detection_engine || window._lastDetectionEngine || 'hybrid';
      const mlDisabled = (rowEng === 'rules_only') || (d.xgb_score == null && d.rf_score == null);
      const hybridScore = d.hybrid_threat_score != null ? Number(d.hybrid_threat_score) : Number(d.attack_score || 0);
      let scoreCellHtml = '';
      if (mlDisabled) {
        const ruleSub = (d.rule_matches && d.rule_matches.length > 0)
          ? `<div style="font-size: 0.65rem; color: var(--status-amber);">Rule ${(hybridScore * 100).toFixed(0)}%</div>`
          : `<div style="font-size: 0.65rem; color: var(--text-dim);">Deterministic Only</div>`;
        scoreCellHtml = `<td class="mono"><strong style="color: var(--text-muted);">ML: Disabled</strong>${ruleSub}</td>`;
      } else {
        const xgbPct = (Number(d.xgb_score != null ? d.xgb_score : (d.attack_score || 0)) * 100).toFixed(1);
        const rfTxt = (d.rf_score != null) ? `RF ${(Number(d.rf_score) * 100).toFixed(1)}%` : '';
        const subLine = (hybridScore > Number(d.attack_score || 0) + 0.01)
          ? `<div style="font-size: 0.65rem; color: var(--status-amber);">Hybrid ${(hybridScore * 100).toFixed(0)}%${rfTxt ? ' · ' + rfTxt : ''}</div>`
          : (rfTxt ? `<div style="font-size: 0.65rem; color: var(--text-dim);">${rfTxt}</div>` : '');
        scoreCellHtml = `<td class="mono"><strong>${xgbPct}%</strong>${subLine}</td>`;
      }
      const srcIpDisp = d.source_ip || String(d.src_endpoint || '').split(':')[0] || '—';

      return `
        <tr class="clickable ${isSelected ? 'selected' : ''}" onclick="selectFlow(${Number(d.flow_id)}, true)">
          <td>
            <strong>#${Number(d.flow_id)}</strong> ${renderStageBadge(d.flow_stage)}
            <div class="mono" style="font-size: 0.67rem; color: var(--text-muted); margin-top: 2px;">Src IP: <strong>${escapeHtml(srcIpDisp)}</strong> · ${escapeHtml(d.src_endpoint || '')} → ${escapeHtml(d.dst_endpoint || '')}</div>
          </td>
          <td>${resBadge}</td>
          <td>${srcBadge}</td>
          ${scoreCellHtml}
          <td>${dqnBadge}</td>
          <td>${gateBadge}</td>
          <td style="font-size: 0.7rem; color: var(--text-muted);">${escapeHtml(rulesStr)}</td>
        </tr>
      `;
    }).join('');
  }
  if (html !== lastDetectionsHtml) {
    lastDetectionsHtml = html;
    tbody.innerHTML = html;
  }
}

function renderTimeline(events) {
  const container = document.getElementById('timeline-list');
  if (!container) return;

  let html = '';
  if (!events || events.length === 0) {
    html = `<div style="text-align: center; color: var(--text-dim); padding: 14px;">No events recorded. Start monitoring to begin real-time event logging.</div>`;
  } else {
    html = events.slice(0, 30).map(ev => {
      const timeStr = ev.timestamp && ev.timestamp.includes('T')
        ? ev.timestamp.split('T')[1].split('.')[0]
        : '--';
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
  if (html !== lastTimelineHtml) {
    lastTimelineHtml = html;
    container.innerHTML = html;
  }
}

function formatCausalState(vec, fallbackScore) {
  if (Array.isArray(vec) && vec.length >= 6) {
    const actionNames = ['ALLOW', 'ALERT', 'RATE_LIM', 'ISOLATE'];
    const prevIdx = Math.max(0, Math.min(3, Math.round(Number(vec[3]) * 3)));
    return `[Sₜ=${Number(vec[0]).toFixed(2)}, ΔSₜ=${Number(vec[1]).toFixed(2)}, N=${Number(vec[2]).toFixed(2)}, aₜ₋₁=${actionNames[prevIdx]}, cₜ=${Number(vec[4]).toFixed(2)}, vₜ=${Number(vec[5]).toFixed(2)}]`;
  }
  const st = Number(fallbackScore || 0).toFixed(2);
  return `[Sₜ=${st} — awaiting DQN step]`;
}

function renderDqnQValues(qVals) {
  let maxIdx = -1;
  if (Array.isArray(qVals) && qVals.length === 4) {
    let best = -Infinity;
    qVals.forEach((v, idx) => {
      if (Number(v) > best) {
        best = Number(v);
        maxIdx = idx;
      }
    });
  }
  for (let i = 0; i < 4; i++) {
    const el = document.getElementById('q-val-' + i);
    if (!el) continue;
    if (Array.isArray(qVals) && qVals.length === 4) {
      el.textContent = Number(qVals[i]).toFixed(2);
      el.style.color = (i === maxIdx) ? 'var(--status-green)' : 'var(--text-muted)';
      el.style.fontWeight = (i === maxIdx) ? '800' : '500';
    } else {
      el.textContent = '--';
      el.style.color = 'var(--text-dim)';
    }
  }
}

function updateDecisionCardHeader(targetFlow) {
  if (!targetFlow) return;
  const flowBadge = document.getElementById('card-flow-badge');
  if (flowBadge) flowBadge.textContent = 'FLOW #' + Number(targetFlow.flow_id);

  const endpEl = document.getElementById('card-endpoints-subtitle');
  if (endpEl) {
    endpEl.textContent = `${targetFlow.src_endpoint || '—'} → ${targetFlow.dst_endpoint || '—'} [${targetFlow.flow_stage || 'COMPLETED'}]`;
  }

  if (targetFlow.src_endpoint) {
    selectedTargetIp = String(targetFlow.src_endpoint).split(':')[0];
    const fwTarget = document.getElementById('fw-target-ip');
    if (fwTarget) fwTarget.textContent = selectedTargetIp;
  }

  const cardVerdict = document.getElementById('card-verdict-pill');
  if (cardVerdict) {
    const isAttack = (targetFlow.result === 'ATTACK');
    cardVerdict.innerHTML = isAttack
      ? '<span class="badge badge-attack" style="font-size: 0.74rem; padding: 3px 9px; white-space: nowrap;">🚨 ATTACK (' + escapeHtml(targetFlow.detection_source || 'HYBRID') + ')</span>'
      : '<span class="badge badge-benign" style="font-size: 0.74rem; padding: 3px 9px; white-space: nowrap;">🟢 BENIGN FLOW</span>';
  }

  const flowEng = targetFlow.detection_engine || window._lastDetectionEngine || 'hybrid';
  const mlDisabled = (flowEng === 'rules_only') || (targetFlow.xgb_score == null && targetFlow.rf_score == null);

  const rfScoreEl = document.getElementById('soc-rf-score');
  if (rfScoreEl) {
    const hybridPct = (Number(targetFlow.hybrid_threat_score != null ? targetFlow.hybrid_threat_score : (targetFlow.attack_score || 0)) * 100).toFixed(1);
    if (mlDisabled) {
      rfScoreEl.textContent = (targetFlow.result === 'ATTACK' || Number(hybridPct) > 0)
        ? `${hybridPct}% (Rule Severity · ML: Disabled)`
        : 'N/A (ML: Disabled)';
      rfScoreEl.style.color = (targetFlow.result === 'ATTACK') ? 'var(--status-red)' : 'var(--text-muted)';
    } else {
      const xgbPct = (Number(targetFlow.xgb_score != null ? targetFlow.xgb_score : (targetFlow.attack_score || 0)) * 100).toFixed(1);
      const rfTxt = targetFlow.rf_score != null ? ` · RF ${(Number(targetFlow.rf_score) * 100).toFixed(1)}%` : '';
      rfScoreEl.textContent = `${hybridPct}% (XGB ${xgbPct}%${rfTxt})`;
      rfScoreEl.style.color = Number(hybridPct) >= 50 ? 'var(--status-red)' : 'var(--status-green)';
    }
  }

  const modelBadgeEl = document.getElementById('soc-model-badge');
  if (modelBadgeEl) {
    modelBadgeEl.textContent = formatModelIdentity(flowEng);
  }
  if (mlDisabled) {
    showShapDisabledRulesOnly();
  }

  const ruleMatchesEl = document.getElementById('soc-rule-matches');
  if (ruleMatchesEl) {
    const rMatches = (targetFlow.rule_matches && targetFlow.rule_matches.length > 0)
      ? targetFlow.rule_matches.join(', ')
      : 'None (Clean RFC & Flood Compliance)';
    ruleMatchesEl.textContent = rMatches;
  }

  const dqnActionEl = document.getElementById('resp-dqn-action');
  if (dqnActionEl) {
    dqnActionEl.textContent = targetFlow.dqn_action || 'ALLOW';
    dqnActionEl.style.color = (targetFlow.dqn_action === 'ISOLATE')
      ? 'var(--status-red)'
      : ((targetFlow.dqn_action === 'RATE_LIMIT' || targetFlow.dqn_action === 'ALERT') ? 'var(--status-amber)' : 'var(--accent)');
  }

  const causalEl = document.getElementById('soc-causal-state');
  if (causalEl) {
    causalEl.textContent = formatCausalState(targetFlow.causal_state, targetFlow.hybrid_threat_score ?? targetFlow.attack_score);
  }
  renderDqnQValues(targetFlow.dqn_q_values);

  const enfEl = document.getElementById('resp-enforced-action');
  if (enfEl) {
    const rawEnf = targetFlow.enforced_action || 'ALLOW';
    const isIso = (rawEnf === 'ISOLATE' || rawEnf.includes('BLOCK'));
    enfEl.textContent = (isIso && !window._lastEnforcementEnabled)
      ? 'ISOLATE (Advisory Only — 0 Host Changes)'
      : rawEnf;
    enfEl.style.color = isIso
      ? (window._lastEnforcementEnabled ? 'var(--status-red)' : 'var(--status-amber)')
      : ((rawEnf === 'RATE_LIMIT' || rawEnf === 'ALERT') ? 'var(--status-amber)' : 'var(--status-green)');
  }

  const gwStatusEl = document.getElementById('inv-gw-status');
  const blastStatusEl = document.getElementById('inv-blast-status');
  const coolStatusEl = document.getElementById('inv-cool-status');
  const reason = String(targetFlow.override_reason || '');
  if (gwStatusEl) {
    if (targetFlow.safety_override && reason.toLowerCase().includes('critical')) {
      gwStatusEl.textContent = 'OVERRIDDEN: Critical Asset Protected';
      gwStatusEl.style.color = 'var(--status-amber)';
    } else {
      gwStatusEl.textContent = 'PASS (Non-Critical Host)';
      gwStatusEl.style.color = 'var(--status-green)';
    }
  }
  if (blastStatusEl) {
    if (targetFlow.safety_override && reason.toLowerCase().includes('blast')) {
      blastStatusEl.textContent = 'OVERRIDDEN: Blast Radius Cap Reached';
      blastStatusEl.style.color = 'var(--status-amber)';
    } else {
      blastStatusEl.textContent = 'PASS (≤ 5% subnet isolated)';
      blastStatusEl.style.color = 'var(--status-green)';
    }
  }
  if (coolStatusEl) {
    if (targetFlow.safety_override && reason.toLowerCase().includes('cooldown')) {
      coolStatusEl.textContent = 'OVERRIDDEN: 30s Cooldown Active';
      coolStatusEl.style.color = 'var(--status-amber)';
    } else {
      coolStatusEl.textContent = 'PASS (Ready)';
      coolStatusEl.style.color = 'var(--status-green)';
    }
  }
}

async function selectFlow(flowId, isManual = true) {
  selectedFlowId = Number(flowId);
  if (isManual) userPinnedFlow = true;
  const clearBtn = document.getElementById('btn-clear-selection');
  if (clearBtn) clearBtn.style.display = 'inline-block';
  const targetFlow = cachedDetections.find(d => Number(d.flow_id) === selectedFlowId) || pinnedFlowRecord;
  if (targetFlow) {
    pinnedFlowRecord = targetFlow;
    updateDecisionCardHeader(targetFlow);
  }
  lastDetectionsHtml = '';
  renderDetectionTable(cachedDetections, cachedAttackDetections);

  const targetEng = (targetFlow && targetFlow.detection_engine) || window._lastDetectionEngine || 'hybrid';
  if (targetEng === 'rules_only' || (targetFlow && targetFlow.xgb_score == null && targetFlow.rf_score == null)) {
    showShapDisabledRulesOnly();
    return;
  }

  if (explanationCache.has(selectedFlowId)) {
    renderShapExplanation(explanationCache.get(selectedFlowId));
    return;
  }

  const container = document.getElementById('shap-bars-container');
  if (container) {
    container.innerHTML = `<div style="text-align: center; color: var(--text-dim); padding: 14px 8px; font-size: 0.74rem;">Computing exact native TreeSHAP for Flow #${selectedFlowId}...</div>`;
  }

  try {
    const res = await fetch('/api/demo/explain?flow_id=' + encodeURIComponent(selectedFlowId));
    if (res.ok) {
      const demoData = await res.json();
      if (demoData.status === 'disabled_in_rules_only') {
        showShapDisabledRulesOnly();
        return;
      }
      if (demoData.status === 'ok') {
        explanationCache.set(selectedFlowId, demoData);
        if (demoData.dqn_q_values) renderDqnQValues(demoData.dqn_q_values);
        renderShapExplanation(demoData);
        return;
      }
    }

    // Fallback to /api/csv/explain if needed
    const resCsv = await fetch('/api/csv/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ flow_id: selectedFlowId, benchmark: 'unified' })
    });
    if (resCsv.ok) {
      const data = await resCsv.json();
      explanationCache.set(selectedFlowId, data);
      renderShapExplanation(data);
      return;
    }
    showShapUnavailable();
  } catch (err) {
    showShapUnavailable();
  }
}

function showShapUnavailable() {
  const container = document.getElementById('shap-bars-container');
  if (container) {
    container.innerHTML = `<div style="text-align: center; color: var(--status-amber); padding: 14px 8px; font-size: 0.74rem; font-weight: 600;">TreeSHAP explanation unavailable for this flow.</div>`;
  }
}

const SHAP_FRIENDLY_LABELS = {
  flow_duration_ms: 'Flow Duration',
  flow_packets_per_s: 'Packet Rate',
  flow_bytes_per_s: 'Byte Rate',
  packet_length_mean: 'Avg Packet Size',
  packet_length_std: 'Packet Size Spread',
  syn_count: 'SYN Flags',
  ack_count: 'ACK Flags',
  rst_count: 'RST Flags',
  fin_count: 'FIN Flags',
  syn_ack_ratio: 'SYN / ACK Ratio',
  protocol: 'Protocol',
  packet_count: 'Packets in Flow',
  is_half_open: 'Half-Open TCP',
  src_unique_dst_ports_10s: 'Ports Probed (10s)',
  src_syn_only_flows_5s: 'Unanswered SYNs (5s)',
  src_udp_pkts_5s: 'UDP Burst (5s)',
  src_icmp_pkts_5s: 'ICMP Burst (5s)',
  src_slow_tcp_sockets_15s: 'Slow Sockets (15s)',
};

function formatShapFeatureValue(name, val) {
  const n = Number(val || 0);
  if (name === 'flow_duration_ms') return n >= 1000 ? `${(n / 1000).toFixed(2)} s` : `${n.toFixed(0)} ms`;
  if (name === 'flow_bytes_per_s') {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB/s`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB/s`;
    return `${n.toFixed(0)} B/s`;
  }
  if (name === 'flow_packets_per_s') return `${n >= 100 ? n.toFixed(0) : n.toFixed(1)} /s`;
  if (name === 'packet_length_mean' || name === 'packet_length_std') return `${n.toFixed(0)} B`;
  if (name === 'is_half_open') return n >= 0.5 ? 'Yes' : 'No';
  if (name === 'protocol') return n === 6 ? 'TCP' : (n === 17 ? 'UDP' : (n === 1 ? 'ICMP' : String(n)));
  if (name === 'syn_ack_ratio') return n.toFixed(2);
  return Number.isInteger(n) ? String(n) : n.toFixed(1);
}

function renderShapExplanation(data) {
  const container = document.getElementById('shap-bars-container');
  if (!container) return;

  const baseValEl = document.getElementById('shap-base-val');
  if (baseValEl && data.base_value !== undefined) {
    baseValEl.textContent = Number(data.base_value).toFixed(3);
  }

  const metaEl = document.getElementById('shap-explainer-meta');
  if (metaEl) {
    const lat = data.explain_latency_ms != null ? `${Number(data.explain_latency_ms).toFixed(2)} ms` : '';
    const model = 'XGBoost Native TreeSHAP';
    metaEl.textContent = lat ? `${model} (${lat})` : model;
  }

  const rawFeats = data.top_features || data.features || [];
  if (!rawFeats || rawFeats.length === 0) {
    showShapUnavailable();
    return;
  }

  const significant = rawFeats.filter(f => Math.abs(Number(f.shap_attribution !== undefined ? f.shap_attribution : (f.attribution || 0))) >= 0.005);
  const feats = (significant.length >= 3 ? significant : rawFeats).slice(0, 7);

  let maxAttr = 0.0001;
  feats.forEach(f => {
    const a = Math.abs(Number(f.shap_attribution !== undefined ? f.shap_attribution : (f.attribution || 0)));
    if (a > maxAttr) maxAttr = a;
  });

  const topDriver = feats[0];
  const topAttr = Number(topDriver.shap_attribution !== undefined ? topDriver.shap_attribution : (topDriver.attribution || 0));
  const topLabel = SHAP_FRIENDLY_LABELS[topDriver.feature] || topDriver.feature;
  const topValFmt = formatShapFeatureValue(topDriver.feature, topDriver.value);
  const verdict = String(data.prediction_label || '').toUpperCase() === 'ATTACK' ? 'ATTACK' : 'BENIGN';
  const summaryHtml = `
    <div style="display: flex; justify-content: space-between; align-items: center; font-size: 0.7rem; margin-bottom: 8px; padding-bottom: 6px; border-bottom: 1px solid var(--border-subtle);">
      <span style="color: var(--text-secondary);">Main driver: <strong>${escapeHtml(topLabel)}</strong> (${escapeHtml(topValFmt)}) pushed toward <strong style="color: ${topAttr >= 0 ? 'var(--status-red)' : 'var(--accent)'};">${topAttr >= 0 ? 'ATTACK' : 'BENIGN'}</strong></span>
      <span class="mono" style="font-size: 0.65rem; color: var(--text-dim);"><span style="color: var(--accent);">← Safe</span> | <span style="color: var(--status-red);">Risk →</span></span>
    </div>
  `;

  const barsHtml = feats.map(f => {
    const attr = Number(f.shap_attribution !== undefined ? f.shap_attribution : (f.attribution || 0));
    const val = (f.value !== undefined) ? Number(f.value) : 0;
    const isPos = (attr >= 0);
    const widthPct = Math.min(100, Math.round((Math.abs(attr) / maxAttr) * 100));
    const friendlyName = SHAP_FRIENDLY_LABELS[f.feature] || f.feature || '';
    const valStr = formatShapFeatureValue(f.feature, val);

    const leftHalf = !isPos
      ? `<div class="shap-bar-fill-neg" style="width: ${widthPct}%; margin-left: auto; border-radius: 2px 0 0 2px;"></div>`
      : '';
    const rightHalf = isPos
      ? `<div class="shap-bar-fill-pos" style="width: ${widthPct}%; margin-right: auto; border-radius: 0 2px 2px 0;"></div>`
      : '';

    const sign = isPos ? '+' : '';
    const colorStyle = isPos ? 'color: var(--status-red);' : 'color: var(--accent);';
    const impactTag = `${sign}${attr.toFixed(2)} ${isPos ? 'Risk' : 'Safe'}`;

    return `
      <div class="shap-bar-row">
        <span class="shap-feat-name" title="${escapeHtml(f.feature || '')}">${escapeHtml(friendlyName)}</span>
        <span class="shap-feat-val">${escapeHtml(valStr)}</span>
        <div class="shap-bar-track">
          <div class="shap-bar-half">${leftHalf}</div>
          <div class="shap-bar-center-line"></div>
          <div class="shap-bar-half">${rightHalf}</div>
        </div>
        <span class="shap-attr-val" style="${colorStyle}; min-width: 78px; text-align: right;">${impactTag}</span>
      </div>
    `;
  }).join('');

  container.innerHTML = summaryHtml + barsHtml;
}

// ---------------------------------------------------- User Actions
function buildStartPayload() {
  const modeSel = document.getElementById('select-mode');
  const engSel = document.getElementById('select-engine');

  const selectedMode = modeSel ? modeSel.value : 'live';
  const detection_engine = engSel ? engSel.value : 'hybrid';
  const mode = (selectedMode === 'raw_pcap') ? 'pcap' : selectedMode;
  const body = { mode, benchmark: 'unified', detection_engine, streaming_snapshots: (mode === 'live') };
  if (selectedMode === 'live') {
    body.interface = 'any';
  } else if (selectedMode === 'raw_pcap') {
    body.pcap = 'official_raw';
    body.pace_speed = 15.0;
  } else if (selectedMode === 'pcap') {
    body.pace_speed = 3.0;
    if (uploadedPcapPath) {
      body.pcap = uploadedPcapPath;
    }
  }
  return body;
}

async function startMonitoring() {
  showBanner('');
  clearSelectedFlow();
  lastRenderedAutoExpFlowId = null;
  lastPacketsHtml = '';
  lastTrafficHtml = '';
  lastDetectionsHtml = '';
  lastTimelineHtml = '';
  explanationCache.clear();
  try {
    const res = await fetch('/api/demo/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildStartPayload())
    });
    const data = await res.json();
    if (data.error) {
      showBanner('⚠️ ' + data.error, true);
    }
    pollDemoStatus();
  } catch (err) {
    showBanner('⚠️ Failed to start monitoring: ' + err.message, true);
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
  showBanner('');
  try {
    clearSelectedFlow();
    pendingUiData = null;
    lastRenderedAutoExpFlowId = null;
    lastPacketsHtml = '';
    lastTrafficHtml = '';
    lastDetectionsHtml = '';
    lastTimelineHtml = '';
    lastDevicesSig = '';
    explanationCache.clear();
    await fetch('/api/demo/reset', { method: 'POST' });
    pollDemoStatus();
  } catch (err) {
    console.error('Reset session failed:', err);
  }
}

function exportData(format) {
  window.location.href = '/api/demo/export?format=' + encodeURIComponent(format);
}

// Backward-compatible entrypoint retained for regression test contract
function startTwoMinuteScenario() {
  return startMonitoring();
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
  if (network.interface) parts.push('Interface: ' + network.interface);
  if (network.ssid) parts.push('SSID: ' + network.ssid);
  if (network.gateway_ip) parts.push('Gateway: ' + network.gateway_ip);
  if (network.local_ip) parts.push('Host: ' + network.local_ip);
  networkEl.textContent = parts.join(' · ') || 'Passive LAN / Wi-Fi Device Discovery';

  const devices = data.devices || [];
  const sig = JSON.stringify([
    network.interface || '',
    network.ssid || '',
    network.gateway_ip || '',
    network.local_ip || '',
    devices.map(d => [d.ip, d.mac, d.is_local, d.is_gateway, d.state, d.live_seen]),
  ]);
  if (sig === lastDevicesSig) {
    return;
  }
  lastDevicesSig = sig;

  const seenCount = devices.filter(d => d.is_local || d.live_seen || d.state === 'reachable' || d.state === 'delay').length;
  if (badgeEl) {
    badgeEl.textContent = `${devices.length} Devices (${seenCount} Active)`;
  }

  if (devices.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-dim); padding: 16px;">Scanning local network interface for active devices...</td></tr>`;
    return;
  }

  tbody.innerHTML = devices.map(d => {
    const badges = [];
    if (d.is_local) badges.push('<span class="badge badge-rf">THIS PC</span>');
    if (d.is_gateway) badges.push('<span class="badge badge-rule">GATEWAY ROUTER</span>');
    const label = d.hostname || d.label || (d.is_gateway ? 'Gateway Router' : 'Local Device');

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

function escapeHtml(str) {
  if (typeof str !== 'string') return String(str || '');
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
