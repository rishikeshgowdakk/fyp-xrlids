"""Enterprise streaming micro-window & anti-false-alarm tests for XRL-IDARS flow engines.

Verifies:
1. 100% D-006 backward compatibility when streaming_snapshots=False (default).
2. Packet #1 stateless fast-path detection for RFC-invalid flags & spoofed IPs (<1ms, 0% FP).
3. Mid-flow detection of ongoing attacks (e.g. open SYN flood with NO FIN/RST) in sub-second time.
4. Zero false alarms on benign single SYNs, 3-way handshakes, DNS, QUIC, HTTPS, and video streams.
5. Short half-open timeout (3s) for unanswered probes without breaking established 120s TCP flows.
6. Anti-false-alarm ML hysteresis gate (suppresses single-window transient spikes, confirms sustained attacks).
7. No port-scan correlator double-counting across repeated mid-flow snapshots of one flow.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xrlids.demo.flow import FlowBuilder
from xrlids.demo.live_lab import LiveLabMonitor
from xrlids.demo.pcap import PacketInfo
from xrlids.flow.canonical_builder import CanonicalFlowBuilder
from xrlids.flow.engine import FlowEngine
from xrlids.models.inference_service import DEFAULT_INFERENCE_SERVICE
from xrlids.rules.engine import RuleEngine


def _pkt(
    ts: float,
    src_ip: str = "192.168.1.50",
    dst_ip: str = "142.250.1.10",
    src_port: int = 51000,
    dst_port: int = 443,
    protocol: int = 6,
    length: int = 120,
    syn: bool = False,
    ack: bool = False,
    rst: bool = False,
    fin: bool = False,
    psh: bool = False,
    urg: bool = False,
    raw_flags: int = 0,
) -> PacketInfo:
    return PacketInfo(
        timestamp=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        packet_length=length,
        is_tcp=(protocol == 6),
        syn=syn,
        ack=ack,
        rst=rst,
        fin=fin,
        psh=psh,
        urg=urg,
        raw_flags=raw_flags,
    )


def test_default_d006_unchanged_without_streaming_flag():
    """All three flow engines preserve exact D-006 wait-for-FIN/RST behavior by default."""
    fb = FlowBuilder(idle_timeout_s=120.0)
    cfb = CanonicalFlowBuilder(idle_timeout_s=120.0)
    eng = FlowEngine(idle_timeout_s=120.0)

    for i in range(30):
        p = _pkt(ts=10.0 + i * 0.2, syn=True)
        assert fb.process_packet(p) == []
        assert cfb.process_packet(p) == []
        assert eng.process_packet(p) == []

    assert len(fb.active_flows) == 1
    assert len(cfb.active_flows) == 1
    assert len(eng.active_flows) == 1


def test_packet1_stateless_fast_path_catches_null_and_spoof_immediately():
    """RFC-illegal NULL scan and spoofed 0.0.0.0 trigger on Packet #1 with no FIN/RST."""
    fb = FlowBuilder(streaming_snapshots=True)
    cfb = CanonicalFlowBuilder(streaming_snapshots=True)
    eng = FlowEngine(streaming_snapshots=True)

    # TCP NULL scan (all flags 0 -> does NOT close flow, yet caught on packet #1!)
    null_pkt = _pkt(ts=1.0, src_ip="10.200.1.2", dst_ip="10.200.1.1", dst_port=22, length=54, raw_flags=0)
    for engine in (fb, cfb, eng):
        out = engine.process_packet(null_pkt)
        assert len(out) == 1
        assert out[0].is_partial is True
        assert out[0].fast_path_triggered is True
        assert out[0].has_null_flags is True
        assert len(engine.active_flows) == 1  # Active flow remains tracked

    # Spoofed 0.0.0.0 TCP SYN (packet #1 fast-path)
    spoof_pkt = _pkt(ts=2.0, src_ip="0.0.0.0", dst_ip="10.200.1.1", dst_port=80, syn=True)
    out_spoof = fb.process_packet(spoof_pkt)
    assert len(out_spoof) == 1
    assert out_spoof[0].fast_path_triggered is True


def test_open_syn_flood_detected_mid_flow_without_fin_or_rst():
    """An ongoing SYN flood that NEVER sends FIN/RST is caught in <0.25s instead of waiting 120s."""
    monitor = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        streaming_snapshots=True,
        snapshot_interval_s=1.0,
        snapshot_packet_stride=20,
    )

    # 25 SYNs over 240ms, connection NEVER closes (no FIN, no RST)
    pkts = [
        _pkt(ts=100.0 + i * 0.01, src_ip="10.200.1.2", dst_ip="10.200.1.1", src_port=40000, dst_port=80, length=54, syn=True)
        for i in range(25)
    ]

    # Feed through a streaming FlowBuilder manually before flush to prove mid-flow alert fires BEFORE flush!
    builder = FlowBuilder(streaming_snapshots=True, snapshot_packet_stride=20)
    mid_flow_emitted = []
    for p in pkts:
        mid_flow_emitted.extend(builder.process_packet(p))

    assert len(mid_flow_emitted) >= 1
    assert mid_flow_emitted[0].is_partial is True
    assert len(builder.active_flows) == 1  # Flow is still open!

    # Score through LiveLabMonitor directly on the mid-flow snapshot (before any FIN/RST/flush)
    monitor._evaluate_and_alert(mid_flow_emitted[0], flow_idx=1, mode="live")
    assert len(monitor.alerts) == 1
    assert monitor.alerts[0].flow_stage == "MID_FLOW"
    assert monitor.alerts[0].is_partial is True
    assert "RULE-SYN-FLOOD" in monitor.alerts[0].rule_matches
    assert monitor.alerts[0].confirmation_state == "CONFIRMED"


def test_minimum_evidence_gate_skips_benign_handshakes_and_dns():
    """Single benign SYNs, 3-way TCP handshakes, and 2-packet DNS never emit premature partial snapshots."""
    fb = FlowBuilder(streaming_snapshots=True)

    # 3-way TCP handshake (3 packets, 20ms)
    assert fb.process_packet(_pkt(1.000, syn=True, length=66)) == []
    assert fb.process_packet(_pkt(1.010, src_ip="142.250.1.10", dst_ip="192.168.1.50", src_port=443, dst_port=51000, syn=True, ack=True, length=66)) == []
    assert fb.process_packet(_pkt(1.020, ack=True, length=54)) == []

    # 2-packet UDP DNS query/response
    assert fb.process_packet(_pkt(1.050, dst_ip="8.8.8.8", src_port=53100, dst_port=53, protocol=17, length=74)) == []
    assert fb.process_packet(_pkt(1.065, src_ip="8.8.8.8", dst_ip="192.168.1.50", src_port=53, dst_port=53100, protocol=17, length=128)) == []

    assert fb.snapshots_emitted == 0


def test_benign_long_lived_https_and_video_streams_produce_zero_false_alarms():
    """Long-lived open HTTPS & streaming video traffic produces mid-flow observations with ZERO false alarms."""
    monitor = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        streaming_snapshots=True,
        snapshot_interval_s=1.0,
        snapshot_packet_stride=20,
    )

    # Realistic 3.5-second open HTTPS video stream (60 packets, no FIN until end)
    pkts = [
        _pkt(10.000, syn=True, length=66),
        _pkt(10.015, src_ip="142.250.1.10", dst_ip="192.168.1.50", src_port=443, dst_port=51000, syn=True, ack=True, length=66),
        _pkt(10.020, ack=True, length=54),
    ]
    for i in range(57):
        t = 10.05 + i * 0.06
        if i % 3 == 0:
            pkts.append(_pkt(t, ack=True, psh=True, length=180))
        else:
            pkts.append(_pkt(t, src_ip="142.250.1.10", dst_ip="192.168.1.50", src_port=443, dst_port=51000, ack=True, length=1420))

    alerts = monitor.process_packet_stream(iter(pkts), mode="live")
    partial_obs = [o for o in monitor.observations if o.is_partial]

    assert len(partial_obs) >= 2, "Expected mid-flow checkpoints during 3.5s active stream"
    assert len(alerts) == 0, f"Unexpected false alarms on benign HTTPS/video stream: {alerts}"
    # Also verify no port-scan false positive from repeated mid-flow snapshots of same port 443
    assert all("RULE-PORT-SCAN-MULTI-FLOW" not in o.rule_matches for o in monitor.observations)


def test_half_open_timeout_expires_unanswered_syn_quickly_but_preserves_established_tcp():
    """Unanswered SYN probes expire in 3s; established TCP flows stay open up to 120s."""
    fb = FlowBuilder(idle_timeout_s=120.0, streaming_snapshots=True, half_open_timeout_s=3.0)

    # Unanswered SYN probe at t=10.0
    fb.process_packet(_pkt(10.0, src_port=40001, dst_port=22, syn=True))
    # Established TCP connection (SYN + SYN-ACK + ACK) at t=10.0..10.05
    fb.process_packet(_pkt(10.0, src_port=50002, dst_port=443, syn=True))
    fb.process_packet(_pkt(10.02, src_ip="142.250.1.10", dst_ip="192.168.1.50", src_port=443, dst_port=50002, syn=True, ack=True))
    fb.process_packet(_pkt(10.05, src_port=50002, dst_port=443, ack=True))

    assert len(fb.active_flows) == 2

    # At t=13.5 (> 3.0s later): unanswered SYN expires, established HTTPS stays open!
    expired = fb.check_timeouts(now=13.5)
    assert len(expired) == 1
    assert expired[0].source_first_port == 40001
    assert len(fb.active_flows) == 1


@dataclass
class _FakeInfResult:
    prediction: int
    attack_score: float
    rf_score: float
    xgb_score: float
    lstm_score: float | None = None
    fusion_score: float | None = None
    inference_source: str = "XGBOOST"


class _ScriptedInferenceService:
    """Returns a scripted sequence of (xgb_score, rf_score) values to test hysteresis."""

    def __init__(self, scores: list[tuple[float, float]]) -> None:
        self._scores = list(scores)
        self._idx = 0

    def infer(self, **kwargs: Any) -> _FakeInfResult:
        xgb, rf = self._scores[min(self._idx, len(self._scores) - 1)]
        self._idx += 1
        return _FakeInfResult(
            prediction=1 if xgb >= 0.50 else 0,
            attack_score=xgb,
            rf_score=rf,
            xgb_score=xgb,
        )


def test_hysteresis_suppresses_single_ml_blip_and_confirms_sustained_mid_flow_attack():
    """Single transient ML spike on a partial snapshot is suppressed; 2 consecutive hits confirm."""
    # Case 1: Single transient spike (0.80, rf=0.20) then drops back to benign (0.05, rf=0.05) -> 0 alerts
    svc_blip = _ScriptedInferenceService([(0.80, 0.20), (0.05, 0.05)])
    mon_blip = LiveLabMonitor(
        inference_service=svc_blip,
        streaming_snapshots=True,
        partial_alert_threshold=0.75,
        partial_confirm_hits=2,
    )
    fb = FlowBuilder(streaming_snapshots=True, snapshot_packet_stride=5, min_packets_for_snapshot=5, min_duration_ms_for_snapshot=10.0)
    snaps = []
    for i in range(10):
        snaps.extend(fb.process_packet(_pkt(1.0 + i * 0.02, ack=True, length=200)))
    assert len(snaps) == 2

    mon_blip._evaluate_and_alert(snaps[0], flow_idx=1, mode="live")
    mon_blip._evaluate_and_alert(snaps[1], flow_idx=2, mode="live")
    assert len(mon_blip.alerts) == 0
    assert mon_blip.observations[0].confirmation_state == "MONITORING_HYSTERESIS"
    assert mon_blip.observations[1].confirmation_state == "BENIGN"

    # Case 2: Sustained anomaly across 2 consecutive micro-windows (0.82 then 0.85) -> confirmed on #2!
    svc_sustained = _ScriptedInferenceService([(0.82, 0.30), (0.85, 0.40)])
    mon_sustained = LiveLabMonitor(
        inference_service=svc_sustained,
        streaming_snapshots=True,
        partial_alert_threshold=0.75,
        partial_confirm_hits=2,
    )
    mon_sustained._evaluate_and_alert(snaps[0], flow_idx=1, mode="live")
    assert len(mon_sustained.alerts) == 0
    mon_sustained._evaluate_and_alert(snaps[1], flow_idx=2, mode="live")
    assert len(mon_sustained.alerts) == 1
    assert mon_sustained.alerts[0].confirmation_state == "CONFIRMED"
    assert mon_sustained.alerts[0].flow_stage == "MID_FLOW"

    # Case 3: Unanimous ultra-high-confidence Champion + Challenger consensus (0.95 & 0.80) -> immediate!
    svc_unanimous = _ScriptedInferenceService([(0.95, 0.80)])
    mon_unanimous = LiveLabMonitor(
        inference_service=svc_unanimous,
        streaming_snapshots=True,
        partial_alert_threshold=0.75,
        partial_confirm_hits=2,
    )
    mon_unanimous._evaluate_and_alert(snaps[0], flow_idx=1, mode="live")
    assert len(mon_unanimous.alerts) == 1
    assert mon_unanimous.alerts[0].confirmation_state == "CONFIRMED"


def test_warmup_and_fast_native_xgb_treeshap_both_benchmarks():
    """Pre-warming + native XGBoost TreeSHAP runs in milliseconds on both CIC-IDS2017 and CSE-CIC-IDS2018."""
    status = DEFAULT_INFERENCE_SERVICE.warmup(("cicids2017", "cse2018"))
    assert status["cicids2017"] == "ready"
    assert status["cse2018"] == "ready"

    sample_r10 = {
        "flow_duration_ms": 240.0,
        "flow_packets_per_s": 104.2,
        "flow_bytes_per_s": 5625.0,
        "packet_length_mean": 54.0,
        "packet_length_std": 0.0,
        "syn_count": 25.0,
        "ack_count": 0.0,
        "rst_count": 0.0,
        "fin_count": 0.0,
        "syn_ack_ratio": 25.0,
    }
    for bench in ("cicids2017", "cse2018"):
        exp = DEFAULT_INFERENCE_SERVICE.explain_xgb_flow(sample_r10, benchmark=bench)
        assert len(exp["features"]) == 10
        assert len(exp["attributions"]) == 10
        assert "XGBoost" in exp["explainer_model"]
        assert exp["explain_latency_ms"] < 50.0


def test_lan_multicast_noise_filter_suppresses_mdns_ssdp_but_keeps_unicast_and_tcp_spoof():
    """Benign LAN discovery multicast/UDP broadcast never triggers false ML alarms, while unicast/TCP spoof stay active."""
    from xrlids.demo.live_lab import _is_benign_lan_multicast_noise

    fb = FlowBuilder()
    # mDNS (UDP 224.0.0.251:5353)
    fb.process_packet(_pkt(1.0, src_ip="192.168.0.105", dst_ip="224.0.0.251", src_port=5353, dst_port=5353, protocol=17))
    # SSDP (UDP 239.255.255.250:1900)
    fb.process_packet(_pkt(1.1, src_ip="192.168.0.105", dst_ip="239.255.255.250", src_port=54000, dst_port=1900, protocol=17))
    # UDP LAN broadcast
    fb.process_packet(_pkt(1.2, src_ip="192.168.0.105", dst_ip="192.168.0.255", src_port=137, dst_port=137, protocol=17))
    # TCP spoof to broadcast — MUST NOT be suppressed
    fb.process_packet(_pkt(1.3, src_ip="192.168.0.115", dst_ip="255.255.255.255", src_port=40000, dst_port=80, protocol=6, syn=True))
    # Normal unicast LAN traffic between two laptops — MUST NOT be suppressed
    fb.process_packet(_pkt(1.4, src_ip="192.168.0.115", dst_ip="192.168.0.109", src_port=50000, dst_port=9090, protocol=6, syn=True))

    flows = fb.flush_all()
    by_dst = {f.dest_first_ip: f for f in flows}
    assert _is_benign_lan_multicast_noise(by_dst["224.0.0.251"]) is True
    assert _is_benign_lan_multicast_noise(by_dst["239.255.255.250"]) is True
    assert _is_benign_lan_multicast_noise(by_dst["192.168.0.255"]) is True
    assert _is_benign_lan_multicast_noise(by_dst["255.255.255.255"]) is False
    assert _is_benign_lan_multicast_noise(by_dst["192.168.0.109"]) is False


def test_real_6d_causal_state_and_live_packet_filtering():
    """Verify real 6D DQN causal state vector and LiveSession packet capture / self-traffic filter."""
    from dashboard.server import LiveSession, available_interfaces, _is_privileged
    from xrlids.live.capture import _detect_local_ipv4
    from xrlids.response.safety import DeterministicSafetyGate
    from xrlids.response.state import StateBuilder
    from xrlids.response.types import ActionSpaceMode
    from xrlids.response.dqn.network import DuelingQNetwork

    # 1. Real 6D causal state populated on LiveLabMonitor observations
    dqn = DuelingQNetwork(input_dim=6, action_dim=4)
    dqn.eval()
    monitor = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        policy=dqn,
        safety_gate=DeterministicSafetyGate(action_mode=ActionSpaceMode.FOUR_ACTION),
        state_builder=StateBuilder(alert_threshold=0.50),
        streaming_snapshots=True,
    )
    pkts = [
        _pkt(10.0 + i * 0.01, src_ip="192.168.0.115", dst_ip="192.168.0.109", src_port=45000, dst_port=80, syn=True, length=54)
        for i in range(6)
    ]
    monitor.process_packet_stream(iter(pkts), mode="live")
    assert len(monitor.observations) >= 1
    cstate = monitor.observations[-1].causal_state
    assert isinstance(cstate, list) and len(cstate) == 6

    # 2. LiveSession._count_packets filters local dashboard self-polling but keeps external LAN packets!
    session = LiveSession()
    session.mode = "live"
    session._server_port = 8000
    session._host_ip = "192.168.0.109"
    wire = [
        # Local browser polling localhost:8000 -> MUST be filtered out
        _pkt(1.0, src_ip="127.0.0.1", dst_ip="127.0.0.1", src_port=52000, dst_port=8000, ack=True, length=120),
        # Second laptop connecting to our IP:8000 -> MUST be captured!
        _pkt(1.1, src_ip="192.168.0.115", dst_ip="192.168.0.109", src_port=52001, dst_port=8000, syn=True, length=66),
        # Second laptop probing port 22 -> MUST be captured!
        _pkt(1.2, src_ip="192.168.0.115", dst_ip="192.168.0.109", src_port=52002, dst_port=22, syn=True, length=66),
    ]
    passed = list(session._count_packets(iter(wire)))
    assert len(passed) == 2
    assert len(session.recent_packets) == 2
    assert session.recent_packets[0]["src_endpoint"] == "192.168.0.115:52001"
    assert session.recent_packets[0]["flags"] == "SYN"
    assert session.recent_packets[1]["dst_endpoint"] == "192.168.0.109:22"

    # 3. Cross-platform helpers never crash
    assert isinstance(_detect_local_ipv4(), str)
    assert isinstance(_is_privileged(), bool)
    assert isinstance(available_interfaces(), list)


def test_real_multi_flow_ddos_syn_flood_triggers_rules_ml_treeshap_dqn_and_gate_immediately():
    """Real ephemeral-port SYN flood (hping3 pattern, no FIN/RST) triggers burst fast-path,
    RULE-DDOS-SYN-FLOOD, XGBoost+RF, Native TreeSHAP, 6D Dueling DQN escalation, and Safety Gate."""
    import torch
    from xrlids.response.dqn.network import DuelingQNetwork
    from xrlids.response.safety import DeterministicSafetyGate
    from xrlids.response.state import StateBuilder
    from xrlids.response.types import ActionSpaceMode

    dqn = DuelingQNetwork(input_dim=6, action_dim=4)
    ckpt = torch.load("models/dqn/dqn_4action_best.pt", map_location="cpu", weights_only=False)
    dqn.load_state_dict(ckpt.get("online_net_state_dict", ckpt.get("model_state_dict", ckpt)))
    dqn.eval()

    monitor = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        policy=dqn,
        safety_gate=DeterministicSafetyGate(action_mode=ActionSpaceMode.FOUR_ACTION),
        state_builder=StateBuilder(alert_threshold=0.50),
        streaming_snapshots=True,
    )

    # 30 SYN packets from 30 distinct ephemeral source ports -> single target port 80, NO FIN/RST!
    builder = FlowBuilder(streaming_snapshots=True)
    emitted = []
    for i in range(30):
        p = _pkt(
            ts=100.0 + i * 0.01,
            src_ip="192.168.0.115",
            dst_ip="192.168.0.109",
            src_port=40000 + i,
            dst_port=80,
            protocol=6,
            length=60,
            syn=True,
        )
        emitted.extend(builder.process_packet(p))

    # Burst fast-path MUST emit BEFORE any timeout/FIN/RST!
    assert len(emitted) >= 20, f"Expected immediate burst fast-path emission, got {len(emitted)}"

    for idx, fl in enumerate(emitted, start=1):
        monitor._evaluate_and_alert(fl, flow_idx=idx, mode="live")

    ddos_alerts = [a for a in monitor.alerts if "RULE-DDOS-SYN-FLOOD" in a.rule_matches]
    assert len(ddos_alerts) >= 1, "Multi-flow SYN flood DDoS must trigger RULE-DDOS-SYN-FLOOD"
    alert = ddos_alerts[0]
    assert alert.src_endpoint.startswith("192.168.0.115:")
    assert alert.dst_endpoint == "192.168.0.109:80"
    assert alert.dqn_action in ("ALERT", "RATE_LIMIT", "ISOLATE")
    assert alert.enforced_action in ("ALERT", "RATE_LIMIT", "ISOLATE")
    assert isinstance(alert.dqn_q_values, list) and len(alert.dqn_q_values) == 4
    assert isinstance(alert.causal_state, list) and len(alert.causal_state) == 6
    assert (alert.hybrid_threat_score or 0.0) >= 0.85

    # Native TreeSHAP explains the real DDoS flow in milliseconds
    exp = DEFAULT_INFERENCE_SERVICE.explain_xgb_flow(alert.details, benchmark="cicids2017")
    assert len(exp["features"]) == 10
    assert exp["explain_latency_ms"] < 25.0


def test_benign_4k_quic_streaming_and_browsing_produce_zero_ddos_false_alarms():
    """High-volume YouTube/QUIC UDP:443 video stream + normal web browsing produce ZERO false alarms."""
    monitor = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        streaming_snapshots=True,
    )
    pkts = []
    # 400 QUIC UDP packets on a single socket to 443 (4K video stream)
    for i in range(400):
        pkts.append(
            _pkt(
                ts=200.0 + i * 0.008,
                src_ip="192.168.0.109",
                dst_ip="142.250.190.14",
                src_port=54321,
                dst_port=443,
                protocol=17,
                length=1350,
            )
        )
    alerts = monitor.process_packet_stream(iter(pkts), mode="live")
    assert len(alerts) == 0, f"False alarm triggered on benign QUIC video stream: {alerts}"


def test_sse_live_stream_endpoint_and_production_ui_no_launch_scenario():
    """Verify /api/live/stream serves valid SSE snapshots and demo.html has no simulator Launch Scenario UI."""
    import json
    import threading
    import urllib.request
    from pathlib import Path
    from dashboard.server import create_server

    demo_html = (Path(__file__).resolve().parents[2] / "dashboard" / "demo.html").read_text(encoding="utf-8")
    assert "Launch Scenario" not in demo_html
    assert "Offline Lab Simulator" not in demo_html

    server = create_server(port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/live/stream?max_events=1", timeout=5) as resp:
            assert resp.status == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            body = resp.read().decode("utf-8")
        assert "event: snapshot" in body
        data_line = next(line for line in body.splitlines() if line.startswith("data: "))
        payload = json.loads(data_line[len("data: "):])
        assert "metrics" in payload
        assert "recent_packets" in payload
        assert "host_ip" in payload
    finally:
        server.shutdown()
        server.server_close()


def test_frontend_hides_interface_and_wifi_badges_while_backend_keeps_both():
    """Verify frontend hides Interface dropdown and WIFI/wlo1 row badges while backend still captures both wlo1 and lo."""
    demo_html = (REPO_ROOT / "dashboard" / "demo.html").read_text(encoding="utf-8")
    demo_js = (REPO_ROOT / "dashboard" / "demo.js").read_text(encoding="utf-8")

    assert "select-interface" not in demo_html
    assert "lbl-interface" not in demo_html
    assert "renderProvenanceBadge" not in demo_js
    assert "body.interface = 'any'" in demo_js


def test_normal_outbound_https_browsing_and_gateway_discovery_produce_zero_false_alarms():
    """Verify normal outbound HTTPS (GRO packet_length_std) and router discovery probes do not false-alarm in live mode."""
    # 1. Completed outbound HTTPS browsing flow where XGB spikes due to GRO std but RF < 0.50
    svc = _ScriptedInferenceService([(0.96, 0.4775)])
    monitor = LiveLabMonitor(
        inference_service=svc,
        streaming_snapshots=True,
        trusted_gateway_ips=frozenset({"192.168.0.1"}),
    )
    t0 = 500.0
    https_pkts = [
        _pkt(t0, src_ip="192.168.0.109", dst_ip="142.250.206.14", src_port=49454, dst_port=443, syn=True, length=74),
        _pkt(t0 + 0.02, src_ip="142.250.206.14", dst_ip="192.168.0.109", src_port=443, dst_port=49454, syn=True, ack=True, length=74),
        _pkt(t0 + 0.03, src_ip="192.168.0.109", dst_ip="142.250.206.14", src_port=49454, dst_port=443, ack=True, length=66),
    ]
    for i in range(9):
        https_pkts.append(
            _pkt(t0 + 1.0 + i * 1.5, src_ip="142.250.206.14", dst_ip="192.168.0.109", src_port=443, dst_port=49454, ack=True, length=3800 if i % 2 == 0 else 66)
        )
    https_pkts.append(_pkt(t0 + 18.5, src_ip="192.168.0.109", dst_ip="142.250.206.14", src_port=49454, dst_port=443, fin=True, ack=True, length=66))

    alerts = monitor.process_packet_stream(iter(https_pkts), mode="live")
    assert len(alerts) == 0, f"Unexpected false alarm on normal outbound HTTPS browsing: {alerts}"
    assert monitor.observations[-1].prediction_label == "BENIGN"
    assert monitor.observations[-1].hybrid_threat_score == 0.0

    # 2. Gateway router 6-port device discovery is suppressed, while non-gateway peer port scan alerts
    benign_svc = _ScriptedInferenceService([(0.01, 0.15)])
    mon_gw = LiveLabMonitor(
        inference_service=benign_svc,
        streaming_snapshots=True,
        trusted_gateway_ips=frozenset({"192.168.0.1"}),
    )
    gw_pkts = []
    for idx, port in enumerate([22, 135, 139, 445, 1883, 8883]):
        ts = 600.0 + idx * 0.02
        gw_pkts.append(_pkt(ts, src_ip="192.168.0.1", dst_ip="192.168.0.109", src_port=41000 + idx, dst_port=port, syn=True, length=60))
        gw_pkts.append(_pkt(ts + 0.001, src_ip="192.168.0.109", dst_ip="192.168.0.1", src_port=port, dst_port=41000 + idx, rst=True, ack=True, length=40))

    gw_alerts = mon_gw.process_packet_stream(iter(gw_pkts), mode="live")
    assert len(gw_alerts) == 0, f"Gateway router discovery should not alert: {gw_alerts}"

    # Non-gateway peer probing 6 ports MUST still trigger RULE-PORT-SCAN-MULTI-FLOW
    peer_pkts = []
    for idx, port in enumerate([22, 135, 139, 445, 1883, 8883]):
        ts = 700.0 + idx * 0.02
        peer_pkts.append(_pkt(ts, src_ip="192.168.0.115", dst_ip="192.168.0.109", src_port=42000 + idx, dst_port=port, syn=True, length=60))
        peer_pkts.append(_pkt(ts + 0.001, src_ip="192.168.0.109", dst_ip="192.168.0.115", src_port=port, dst_port=42000 + idx, rst=True, ack=True, length=40))

    peer_alerts = mon_gw.process_packet_stream(iter(peer_pkts), mode="live")
    assert any("RULE-PORT-SCAN-MULTI-FLOW" in a.rule_matches for a in peer_alerts)

    # 3. Normal established multi-port web browsing (>4 ACKs, >500B, 0 RST) must not trigger port-scan rule
    re = RuleEngine()
    fb = FlowBuilder()
    for idx, port in enumerate([80, 443, 5228, 3478, 8443]):
        ts = 800.0 + idx * 0.5
        for k in range(5):
            fb.process_packet(_pkt(ts + k * 0.01, src_ip="192.168.0.109", dst_ip=f"142.250.1.{idx+1}", src_port=55000 + idx, dst_port=port, syn=(k == 0), ack=(k > 0), length=200))
        fb.process_packet(_pkt(ts + 0.06, src_ip="192.168.0.109", dst_ip=f"142.250.1.{idx+1}", src_port=55000 + idx, dst_port=port, fin=True, ack=True, length=60))
    for fl in fb.flush_all():
        assert all(m.rule_id != "RULE-PORT-SCAN-MULTI-FLOW" for m in re.evaluate_flow(fl))
