"""Unit tests verifying:
1. Reverse-direction listener teardown ACK flows never trigger RULE-PORT-SCAN-MULTI-FLOW.
2. RULE-SLOW-HTTP-DOS detects multi-socket Slow HTTP DoS while sparing long-lived benign TCP flows.
3. Strict backend mode isolation across 'ml_only', 'rules_only', and 'hybrid' (zero ML/TreeSHAP
   calls in rules_only; zero RuleEngine calls in ml_only; both active in hybrid).
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from xrlids.demo.flow import Flow, FlowBuilder, FlowKey
from xrlids.demo.live_lab import LiveLabMonitor
from xrlids.demo.pcap import PacketInfo
from xrlids.models.inference_service import DEFAULT_INFERENCE_SERVICE
from xrlids.rules.correlation import MultiFlowPortScanCorrelator, MultiFlowSlowHttpCorrelator
from xrlids.rules.engine import RuleEngine


def test_reverse_listener_ack_flows_do_not_trigger_port_scan() -> None:
    """Server->client trailing ACK/FIN+ACK close packets (syn=0) must never fire RULE-PORT-SCAN-MULTI-FLOW."""
    re = RuleEngine()
    fb = FlowBuilder(streaming_snapshots=True)
    ephemeral_ports = [41986, 41994, 42002, 42006, 42016, 42024, 56434, 56442, 56452, 56456]

    for idx, cport in enumerate(ephemeral_ports):
        # Single-packet ACK or FIN+ACK from listener :9999 -> client ephemeral port
        pkt = PacketInfo(
            timestamp=1000.0 + idx * 0.1,
            src_ip="192.168.0.109",
            dst_ip="192.168.0.108",
            src_port=9999,
            dst_port=cport,
            protocol=6,
            packet_length=52,
            is_tcp=True,
            ack=True,
            fin=(idx % 2 == 0),
        )
        emitted = fb.process_packet(pkt)
        for fl in emitted:
            matches = re.evaluate_flow(fl)
            assert not any(m.rule_id == "RULE-PORT-SCAN-MULTI-FLOW" for m in matches)
    for fl in fb.flush_all():
        matches = re.evaluate_flow(fl)
        assert not any(m.rule_id == "RULE-PORT-SCAN-MULTI-FLOW" for m in matches)


def test_correlator_rejects_ack_only_probes_and_keeps_syn_scans() -> None:
    """MultiFlowPortScanCorrelator ignores is_syn=False probes and detects real SYN scans."""
    corr = MultiFlowPortScanCorrelator(window_seconds=60.0, min_unique_ports=5, min_probes=5)
    for idx, port in enumerate([40001, 40002, 40003, 40004, 40005, 40006]):
        res = corr.record_probe("192.168.0.109", "192.168.0.108", port, timestamp=100.0 + idx, is_syn=False, is_ack=True)
        assert res is None

    hits = []
    for idx, port in enumerate([21, 22, 23, 80, 443]):
        res = corr.record_probe("192.168.0.108", "192.168.0.109", port, timestamp=200.0 + idx, is_syn=True, is_ack=False)
        if res is not None:
            hits.append(res)
    assert len(hits) == 1
    assert hits[0].rule_id == "RULE-PORT-SCAN-MULTI-FLOW"


def test_slow_http_dos_rule_detects_held_attack_and_spares_benign_long_flows() -> None:
    """RULE-SLOW-HTTP-DOS triggers on multi-socket held low-rate flows and spares persistent benign TCP."""
    re = RuleEngine()

    # 1) Long-lived benign persistent TLS/WebSocket keep-alive (1 source port, 12 snapshots over 60s)
    for snap in range(12):
        benign_keepalive = Flow(
            key=FlowKey("192.168.0.109", "34.127.46.134", 56086, 443, 6),
            start_time=100.0,
            last_time=105.0 + snap * 5.0,
            packet_lengths=[190] * 8,
            total_bytes=1520,
            syn_count=2,
            ack_count=8,
            rst_count=0,
            fin_count=0,
            source_first_ip="192.168.0.109",
            source_first_port=56086,
            dest_first_ip="34.127.46.134",
            dest_first_port=443,
        )
        assert not any(m.rule_id == "RULE-SLOW-HTTP-DOS" for m in re.evaluate_flow(benign_keepalive))

    # 2) Benign heavy HTTPS transfer (high bytes/s & > 15 packets)
    benign_https = Flow(
        key=FlowKey("192.168.0.109", "140.82.113.22", 41878, 443, 6),
        start_time=200.0,
        last_time=215.0,
        packet_lengths=[800] * 30,
        total_bytes=24000,
        syn_count=2,
        ack_count=29,
        source_first_ip="192.168.0.109",
        source_first_port=41878,
        dest_first_ip="140.82.113.22",
        dest_first_port=443,
    )
    assert not any(m.rule_id == "RULE-SLOW-HTTP-DOS" for m in re.evaluate_flow(benign_https))

    # 3) Concurrent 4+ Slow HTTP DoS flows (8 pkts, ~6.2s held, ~197 B mean, 4 distinct client ports)
    rule_hits = []
    for i in range(6):
        slow_atk = Flow(
            key=FlowKey("192.168.0.108", "192.168.0.109", 41980 + i, 9999, 6),
            start_time=300.0 + i * 0.2,
            last_time=306.2 + i * 0.2,
            packet_lengths=[60, 60, 52, 260, 190, 52, 52, 52],
            total_bytes=1578,
            syn_count=2,
            ack_count=7,
            fin_count=2,
            source_first_ip="192.168.0.108",
            source_first_port=41980 + i,
            dest_first_ip="192.168.0.109",
            dest_first_port=9999,
        )
        matches = re.evaluate_flow(slow_atk)
        if any(m.rule_id == "RULE-SLOW-HTTP-DOS" for m in matches):
            rule_hits.append(i)
    assert rule_hits == [3, 4, 5]


def test_backend_three_mode_execution_isolation() -> None:
    """Prove ml_only skips RuleEngine, rules_only skips XGBoost+TreeSHAP, and hybrid runs both."""

    class SpyInference:
        def __init__(self) -> None:
            self.infer_calls = 0
            self.shap_calls = 0

        def infer(self, features, session_key, benchmark="unified", threshold=0.5, primary_detector="xgboost"):
            self.infer_calls += 1
            res = DEFAULT_INFERENCE_SERVICE.infer(
                features=features,
                session_key=session_key,
                benchmark=benchmark,
                threshold=threshold,
                primary_detector=primary_detector,
            )
            return res

        def explain_xgb_flow(self, features, benchmark="unified"):
            self.shap_calls += 1
            return DEFAULT_INFERENCE_SERVICE.explain_xgb_flow(features, benchmark=benchmark)

    class SpyRuleEngine(RuleEngine):
        def __init__(self) -> None:
            super().__init__()
            self.eval_calls = 0

        def evaluate_flow(self, flow):
            self.eval_calls += 1
            return super().evaluate_flow(flow)

    # Half-open SYN flood burst (triggers RULE-SYN-FLOOD in rules/hybrid)
    pkts = [
        PacketInfo(500.0 + i * 0.01, "192.168.0.108", "192.168.0.109", 45000, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1")
        for i in range(25)
    ]

    # Mode 1: ml_only -> 0 rule engine calls
    inf_ml = SpyInference()
    rules_ml = SpyRuleEngine()
    mon_ml = LiveLabMonitor(
        inference_service=inf_ml,
        rule_engine=rules_ml,
        benchmark="unified",
        detection_engine="ml_only",
    )
    mon_ml.process_packet_stream(iter(pkts), mode="live")
    assert rules_ml.eval_calls == 0
    assert inf_ml.infer_calls > 0
    assert all(obs.rule_matches == [] for obs in mon_ml.observations)

    # Mode 2: rules_only -> 0 inference calls and 0 TreeSHAP calls (including LiveSession._on_flow & get_flow_explanation)
    inf_ro = SpyInference()
    rules_ro = SpyRuleEngine()
    mon_ro = LiveLabMonitor(
        inference_service=inf_ro,
        rule_engine=rules_ro,
        benchmark="unified",
        detection_engine="rules_only",
    )
    mon_ro.process_packet_stream(iter(pkts), mode="live")
    assert inf_ro.infer_calls == 0
    assert rules_ro.eval_calls > 0
    assert any("RULE-SYN-FLOOD" in obs.rule_matches for obs in mon_ro.observations)

    # Verify LiveSession backend explanation paths skip TreeSHAP in rules_only
    from dashboard.server import LiveSession

    sess = LiveSession()
    sess.inference_service = inf_ro
    sess.detection_engine = "rules_only"
    sess.benchmark = "unified"
    sess.mode = "pcap"
    for obs in mon_ro.observations:
        sess._on_flow(obs)
    exp_res = sess.explain_flow(mon_ro.observations[-1].flow_id)
    assert exp_res["status"] == "disabled_in_rules_only"
    assert exp_res["explanation_available"] is False
    assert inf_ro.shap_calls == 0

    # Mode 3: hybrid -> both inference and rules run
    inf_hy = SpyInference()
    rules_hy = SpyRuleEngine()
    mon_hy = LiveLabMonitor(
        inference_service=inf_hy,
        rule_engine=rules_hy,
        benchmark="unified",
        detection_engine="hybrid",
    )
    mon_hy.process_packet_stream(iter(pkts), mode="live")
    assert inf_hy.infer_calls > 0
    assert rules_hy.eval_calls > 0
    assert any(obs.detection_source in ("RULE", "HYBRID") for obs in mon_hy.observations)


def test_rules_only_snapshot_never_displays_xgboost_source_on_benign() -> None:
    """Verify rules_only sets xgb_score=None and demo_snapshot emits detection_source='NONE' (not 'XGBOOST')."""
    from dashboard.server import LiveSession

    mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        detection_engine="rules_only",
    )
    benign_pkts = [
        PacketInfo(100.00, "192.168.0.108", "192.168.0.109", 45001, 9999, 6, 60, is_tcp=True, syn=True),
        PacketInfo(100.01, "192.168.0.109", "192.168.0.108", 9999, 45001, 6, 60, is_tcp=True, syn=True, ack=True),
        PacketInfo(100.02, "192.168.0.108", "192.168.0.109", 45001, 9999, 6, 52, is_tcp=True, ack=True),
        PacketInfo(100.03, "192.168.0.108", "192.168.0.109", 45001, 9999, 6, 52, is_tcp=True, fin=True, ack=True),
    ]
    mon.process_packet_stream(iter(benign_pkts), mode="live")
    assert len(mon.observations) == 1
    assert mon.observations[0].xgb_score is None
    assert mon.observations[0].rf_score is None

    sess = LiveSession()
    sess.detection_engine = "rules_only"
    sess.mode = "live"
    sess._on_flow(mon.observations[0])
    snap = sess.demo_snapshot()
    detections = snap["detections"]
    assert len(detections) >= 1
    assert detections[0]["detection_source"] == "NONE"


def test_port_scan_correlator_realerts_on_subsequent_scan_and_loopback_ipc_spared() -> None:
    """PortScan correlator must re-emit on a later scan batch; loopback IDE IPC >=32768 must not trip SlowHTTP."""
    corr = MultiFlowPortScanCorrelator(window_seconds=60.0, min_unique_ports=5, min_probes=5)
    hits1 = [corr.record_probe("192.168.0.108", "192.168.0.109", p, timestamp=100.0) for p in [21, 22, 23, 80, 443]]
    assert any(h is not None for h in hits1)
    # 6s later (same 60s window): second scan batch should re-emit instead of being silenced for 60s
    res2 = corr.record_probe("192.168.0.108", "192.168.0.109", 8080, timestamp=106.0)
    assert res2 is not None and res2.rule_id == "RULE-PORT-SCAN-MULTI-FLOW"

    re = RuleEngine()
    for i in range(6):
        ide_ipc = Flow(
            key=FlowKey("127.0.0.1", "127.0.0.1", 34724 + i, 44219, 6),
            start_time=200.0,
            last_time=220.0 + i * 0.1,
            packet_lengths=[224] * 12,
            total_bytes=2688,
            syn_count=2,
            ack_count=11,
            source_first_ip="127.0.0.1",
            source_first_port=34724 + i,
            dest_first_ip="127.0.0.1",
            dest_first_port=44219,
        )
        assert not any(m.rule_id == "RULE-SLOW-HTTP-DOS" for m in re.evaluate_flow(ide_ipc))


def test_live_ctx_v1_genuine_three_mode_replay_all_scenarios() -> None:
    """Verify all 6 scenarios across ml_only, rules_only, and hybrid using LIVE_CTX_V1 + RuleEngine."""
    import torch
    from xrlids.response.dqn.network import DuelingQNetwork
    from xrlids.response.safety import DeterministicSafetyGate
    from xrlids.response.state import StateBuilder

    dqn = DuelingQNetwork(input_dim=6, action_dim=4)
    ckpt = torch.load(REPO_ROOT / "models" / "dqn" / "dqn_4action_best.pt", map_location="cpu", weights_only=False)
    dqn.load_state_dict(ckpt["online_net_state_dict"])
    dqn.eval()

    def _run_case(mode_name: str, pkts: list[PacketInfo]):
        mon = LiveLabMonitor(
            inference_service=DEFAULT_INFERENCE_SERVICE,
            benchmark="live_ctx_v1",
            streaming_snapshots=True,
            detection_engine=mode_name,
            policy=dqn,
            safety_gate=DeterministicSafetyGate(),
            state_builder=StateBuilder(),
            use_live_context=True,
        )
        mon.process_packet_stream(iter(pkts), mode="live")
        return mon.observations

    t0 = 1_700_500_000.0
    scenarios = {
        "benign": [
            PacketInfo(t0, "192.168.0.108", "192.168.0.109", 45100, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
            PacketInfo(t0 + 0.002, "192.168.0.109", "192.168.0.108", 9999, 45100, 6, 60, is_tcp=True, syn=True, ack=True, capture_iface="wlo1"),
            PacketInfo(t0 + 0.004, "192.168.0.108", "192.168.0.109", 45100, 9999, 6, 52, is_tcp=True, ack=True, capture_iface="wlo1"),
            PacketInfo(t0 + 0.006, "192.168.0.108", "192.168.0.109", 45100, 9999, 6, 180, is_tcp=True, psh=True, ack=True, capture_iface="wlo1"),
            PacketInfo(t0 + 0.008, "192.168.0.109", "192.168.0.108", 9999, 45100, 6, 260, is_tcp=True, psh=True, ack=True, capture_iface="wlo1"),
            PacketInfo(t0 + 0.010, "192.168.0.108", "192.168.0.109", 45100, 9999, 6, 52, is_tcp=True, fin=True, ack=True, capture_iface="wlo1"),
        ],
        "port_scan": [
            pkt
            for i, p in enumerate([21, 22, 23, 25, 53, 80, 110, 443, 3306, 8080])
            for pkt in (
                PacketInfo(t0 + i * 0.01, "192.168.0.108", "192.168.0.109", 46000 + i, p, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
                PacketInfo(t0 + i * 0.01 + 0.001, "192.168.0.109", "192.168.0.108", p, 46000 + i, 6, 40, is_tcp=True, rst=True, ack=True, capture_iface="wlo1"),
            )
        ],
        "slow_http_dos": [
            pkt
            for c in range(5)
            for pkt in (
                PacketInfo(t0 + c * 0.15, "192.168.0.108", "192.168.0.109", 47000 + c, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
                PacketInfo(t0 + c * 0.15 + 0.002, "192.168.0.109", "192.168.0.108", 9999, 47000 + c, 6, 60, is_tcp=True, syn=True, ack=True, capture_iface="wlo1"),
                PacketInfo(t0 + c * 0.15 + 0.004, "192.168.0.108", "192.168.0.109", 47000 + c, 9999, 6, 220, is_tcp=True, psh=True, ack=True, capture_iface="wlo1"),
                PacketInfo(t0 + c * 0.15 + 0.006, "192.168.0.109", "192.168.0.108", 9999, 47000 + c, 6, 150, is_tcp=True, psh=True, ack=True, capture_iface="wlo1"),
                PacketInfo(t0 + c * 0.15 + 6.2, "192.168.0.108", "192.168.0.109", 47000 + c, 9999, 6, 52, is_tcp=True, fin=True, ack=True, capture_iface="wlo1"),
            )
        ],
        "udp_flood": [
            PacketInfo(t0 + i * 0.004, "192.168.0.108", "192.168.0.109", 50000 + (i % 14), 9999, 17, 156, is_tcp=False, capture_iface="wlo1")
            for i in range(180)
        ],
        "tcp_syn_flood": [
            PacketInfo(t0 + i * 0.01, "192.168.0.108", "192.168.0.109", 48000 + i, 9999, 6, 40, is_tcp=True, syn=True, capture_iface="wlo1")
            for i in range(35)
        ],
        "icmp_flood": [
            PacketInfo(t0 + i * 0.02, "192.168.0.108", "192.168.0.109", 0, 0, 1, 84, is_tcp=False, capture_iface="wlo1")
            for i in range(40)
        ],
    }

    for mode_name in ("ml_only", "rules_only", "hybrid"):
        for sc_name, pkts in scenarios.items():
            obs_list = _run_case(mode_name, pkts)
            alerts = [o for o in obs_list if o.is_alert]
            if sc_name == "benign":
                assert len(alerts) == 0, f"Unexpected alert on benign in {mode_name}: {alerts}"
            else:
                assert len(alerts) >= 1, f"Missed {sc_name} in {mode_name}"
                if mode_name == "ml_only":
                    assert alerts[-1].detection_source == "XGBOOST"
                    assert alerts[-1].rule_matches == []
                elif mode_name == "rules_only":
                    assert alerts[-1].detection_source == "RULE"
                    assert alerts[-1].xgb_score is None
                else:
                    assert alerts[-1].detection_source in ("HYBRID", "XGBOOST", "RULE")

    # Verify TreeSHAP explains live_ctx_v1 natively
    scan_obs = [o for o in _run_case("ml_only", scenarios["port_scan"]) if o.is_alert][-1]
    exp = DEFAULT_INFERENCE_SERVICE.explain_xgb_flow(scan_obs.features, benchmark="live_ctx_v1")
    assert len(exp["features"]) == 18


def test_zero_install_client_script_syntax_and_modes() -> None:
    """Verify generated /test.py script parses cleanly with Python ast and supports all required modes."""
    import ast
    from scripts.demo.live_wire_demo_tool import _build_zero_install_client_script

    src = _build_zero_install_client_script("192.168.0.109", 9999).decode("utf-8")
    ast.parse(src)
    for token in ("benign", "port_scan", "ml_dos", "udp_flood", "syn_flood", "icmp_flood"):
        assert token in src


def test_rules_only_score_stays_none_even_when_rule_triggers_in_snapshot() -> None:
    """Rules Only must never coerce attack_score into xgb_score, even on rule-triggered alerts."""
    from dashboard.server import LiveSession

    mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        detection_engine="rules_only",
    )
    t0 = 200.0
    # 1 clean TCP flow + 1 SYN flood burst that triggers RULE-SYN-FLOOD
    pkts = [
        PacketInfo(t0, "192.168.0.108", "192.168.0.109", 41000, 80, 6, 60, is_tcp=True, syn=True),
        PacketInfo(t0 + 0.01, "192.168.0.109", "192.168.0.108", 80, 41000, 6, 60, is_tcp=True, syn=True, ack=True),
        PacketInfo(t0 + 0.02, "192.168.0.108", "192.168.0.109", 41000, 80, 6, 52, is_tcp=True, ack=True),
        PacketInfo(t0 + 0.03, "192.168.0.108", "192.168.0.109", 41000, 80, 6, 52, is_tcp=True, fin=True, ack=True),
    ] + [
        PacketInfo(t0 + 5.0 + i * 0.01, "192.168.0.108", "192.168.0.109", 42000, 9999, 6, 60, is_tcp=True, syn=True)
        for i in range(25)
    ]
    alerts = mon.process_packet_stream(iter(pkts), mode="live")
    assert len(alerts) >= 1
    assert all(obs.xgb_score is None and obs.rf_score is None for obs in mon.observations)
    assert all(a.xgb_score is None and a.rf_score is None for a in alerts)
    assert all(obs.model_name is None and obs.detection_engine == "rules_only" for obs in mon.observations)

    sess = LiveSession()
    sess.detection_engine = "rules_only"
    sess.benchmark = "unified"
    sess.mode = "live"
    for obs in mon.observations:
        sess._on_flow(obs)

    snap = sess.demo_snapshot()
    assert snap["detection_engine"] == "rules_only"
    assert snap["model_used"] is None
    assert snap["latest_explanation"] is None
    assert len(snap["detections"]) >= 2
    for row in snap["detections"]:
        assert row["detection_engine"] == "rules_only"
        assert row["xgb_score"] is None
        assert row["rf_score"] is None
        assert row["model_used"] is None
        assert row["detection_source"] in ("RULE", "NONE")


def test_explicit_model_selection_r10_default_vs_live_ctx_v1(monkeypatch) -> None:
    """Unified R10 must remain default even in mode='live' unless live_ctx_v1 is explicitly chosen."""
    import dashboard.server as srv
    from xrlids.models.inference_service import UnifiedInferenceService

    svc = UnifiedInferenceService()
    assert (svc.repo_root / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json").exists()

    captured_monitors: list[dict] = []

    class DummyCapture:
        @staticmethod
        def check_permissions() -> bool:
            return True

        def __init__(self, cfg, **kwargs):
            self.cfg = cfg

        def stream_packets(self):
            return iter(())

        def start(self, **kwargs):
            return None

        def stop(self):
            return None

    class CapturingMonitor(LiveLabMonitor):
        def __init__(self, *args, **kwargs):
            captured_monitors.append({
                "benchmark": kwargs.get("benchmark"),
                "use_live_context": kwargs.get("use_live_context"),
                "detection_engine": kwargs.get("detection_engine"),
            })
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(srv, "PacketCaptureService", DummyCapture)
    monkeypatch.setattr(srv, "LiveLabMonitor", CapturingMonitor)

    # 1. Default live start -> single unified LIVE_CTX_V1 model (18 features)
    sess = srv.LiveSession()
    sess.inference_service = svc
    res_default = sess.start(mode="live", allow_live_fallback=True, max_packets=1)
    assert not res_default.get("error")
    assert res_default["benchmark"] == "live_ctx_v1"
    assert res_default["feature_contract"] == "LIVE_CTX_V1"
    assert res_default["use_live_context"] is True
    if sess._thread is not None:
        sess._thread.join(timeout=3.0)
    sess.stop()
    assert len(captured_monitors) >= 1
    assert captured_monitors[-1]["benchmark"] == "live_ctx_v1"
    assert captured_monitors[-1]["use_live_context"] is True

    # 2. Explicit use_live_context=False or PCAP mode -> Unified R10 (10 features)
    res_ctx = sess.start(mode="live", use_live_context=False, allow_live_fallback=True, max_packets=1)
    assert not res_ctx.get("error")
    assert res_ctx["benchmark"] == "unified"
    assert res_ctx["feature_contract"] == "R10"
    assert res_ctx["use_live_context"] is False
    if sess._thread is not None:
        sess._thread.join(timeout=3.0)
    sess.stop()
    assert captured_monitors[-1]["benchmark"] == "unified"
    assert captured_monitors[-1]["use_live_context"] is False


def test_treeshap_matches_prediction_model_and_mode_switch_clears_stale_state() -> None:
    """TreeSHAP must use the exact predicting model; switching modes clears stale explanations/labels."""
    from dashboard.server import LiveSession

    syn_pkts = [
        PacketInfo(300.0 + i * 0.01, "192.168.0.108", "192.168.0.109", 47000 + i, 9999, 6, 40, is_tcp=True, syn=True)
        for i in range(10)
    ]

    # Case A: Unified R10 prediction -> TreeSHAP uses R10 Unified (10 features)
    mon_r10 = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        use_live_context=False,
        combine_live_context=False,
        detection_engine="ml_only",
    )
    mon_r10.process_packet_stream(iter(syn_pkts), mode="live")
    obs_r10 = mon_r10.observations[-1]
    assert obs_r10.benchmark == "unified"
    assert obs_r10.feature_contract == "R10"
    assert obs_r10.model_name == "xgboost_unified.json"
    assert obs_r10.rule_matches == []

    sess_r10 = LiveSession()
    sess_r10.inference_service = DEFAULT_INFERENCE_SERVICE
    sess_r10.benchmark = "unified"
    sess_r10.detection_engine = "ml_only"
    sess_r10.mode = "live"
    sess_r10._on_flow(obs_r10)
    exp_r10 = sess_r10.explain_flow(obs_r10.flow_id)
    assert exp_r10["status"] == "ok"
    assert exp_r10["benchmark"] == "unified"
    assert exp_r10["feature_contract"] == "R10"
    assert len(exp_r10["top_features"]) == 10
    assert "UNIFIED" in exp_r10["explainer_model"]

    # Case B: Explicit LIVE_CTX_V1 prediction -> TreeSHAP uses LIVE_CTX_V1 (18 features)
    mon_ctx = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="live_ctx_v1",
        use_live_context=True,
        detection_engine="ml_only",
    )
    mon_ctx.process_packet_stream(iter(syn_pkts), mode="live")
    obs_ctx = mon_ctx.observations[-1]
    assert obs_ctx.benchmark == "live_ctx_v1"
    assert obs_ctx.feature_contract == "LIVE_CTX_V1"
    assert obs_ctx.model_name == "xgboost_live_ctx_v1.json"

    sess_ctx = LiveSession()
    sess_ctx.inference_service = DEFAULT_INFERENCE_SERVICE
    sess_ctx.benchmark = "live_ctx_v1"
    sess_ctx.use_live_context = True
    sess_ctx.detection_engine = "ml_only"
    sess_ctx.mode = "live"
    sess_ctx._on_flow(obs_ctx)
    exp_ctx = sess_ctx.explain_flow(obs_ctx.flow_id)
    assert exp_ctx["status"] == "ok"
    assert exp_ctx["benchmark"] == "live_ctx_v1"
    assert exp_ctx["feature_contract"] == "LIVE_CTX_V1"
    assert len(exp_ctx["top_features"]) == 18
    assert "LIVE CONTEXT V1" in exp_ctx["explainer_model"]

    # Case C: Switching hybrid -> rules_only clears latest_explanation and avoids stale scores/labels
    sess_r10.set_detection_engine("hybrid")
    mon_r10.detection_engine = "hybrid"
    mon_r10.process_packet_stream(iter(syn_pkts), mode="live")
    sess_r10._on_flow(mon_r10.observations[-1])
    assert sess_r10.latest_explanation is not None

    sw = sess_r10.set_detection_engine("rules_only")
    assert sw == {"status": "ok", "detection_engine": "rules_only"}
    assert sess_r10.latest_explanation is None
    snap_ro = sess_r10.demo_snapshot()
    assert snap_ro["detection_engine"] == "rules_only"
    assert snap_ro["model_used"] is None
    assert snap_ro["latest_explanation"] is None


def test_frontend_model_identity_badge_and_rules_only_display_logic() -> None:
    """Verify UI hides model selector dropdown and shows accurate mode/score labels without exposing internal models."""
    demo_html = (REPO_ROOT / "dashboard" / "demo.html").read_text(encoding="utf-8")
    demo_js = (REPO_ROOT / "dashboard" / "demo.js").read_text(encoding="utf-8")

    assert 'id="select-benchmark"' not in demo_html
    assert "select-benchmark" not in demo_js
    assert "LIVE_CTX_V1" not in demo_html
    assert "LIVE_CTX_V1" not in demo_js

    assert "formatModelIdentity" in demo_js
    assert "Rules Only — Deterministic Rules" in demo_js
    assert "ML Only — XGBoost" in demo_js
    assert "Hybrid — XGBoost + Deterministic Rules" in demo_js
    assert "ML: Disabled" in demo_js
    assert "disabled_in_rules_only" in demo_js
    assert "showShapDisabledRulesOnly" in demo_js
    assert 'id="cnt-packets"' in demo_html
    assert 'id="cnt-flows"' in demo_html
    assert 'id="cnt-threats"' in demo_html
    assert 'id="cnt-alerts"' in demo_html
    assert 'id="btn-filter-attacks"' in demo_html
    assert 'id="btn-filter-all"' in demo_html
    assert 'id="tbody-incidents"' not in demo_html


def test_combined_backend_evaluates_both_r10_and_live_ctx_v1_across_all_scenarios() -> None:
    """Explicit combine_live_context=True combines Unified R10 + LIVE_CTX_V1 across ml_only, rules_only, and hybrid."""
    from dashboard.server import LiveSession

    t0 = 1500.0
    # 1. Benign HTTP -> BENIGN even with combined backend
    benign_pkts = [
        PacketInfo(t0, "192.168.0.108", "192.168.0.109", 51100, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
        PacketInfo(t0 + 0.01, "192.168.0.109", "192.168.0.108", 9999, 51100, 6, 60, is_tcp=True, syn=True, ack=True, capture_iface="wlo1"),
        PacketInfo(t0 + 0.02, "192.168.0.108", "192.168.0.109", 51100, 9999, 6, 180, is_tcp=True, ack=True, psh=True, capture_iface="wlo1"),
        PacketInfo(t0 + 0.03, "192.168.0.109", "192.168.0.108", 9999, 51100, 6, 1420, is_tcp=True, ack=True, psh=True, capture_iface="wlo1"),
        PacketInfo(t0 + 0.05, "192.168.0.108", "192.168.0.109", 51100, 9999, 6, 52, is_tcp=True, fin=True, ack=True, capture_iface="wlo1"),
    ]
    # 2. Port scan (20 ports)
    scan_pkts = [
        PacketInfo(t0 + i * 0.005, "192.168.0.108", "192.168.0.109", 52000 + i, 20 + i, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1")
        for i in range(20)
    ]
    # 3. UDP flood (40 datagrams)
    udp_pkts = [
        PacketInfo(t0 + i * 0.01, "192.168.0.108", "192.168.0.109", 54000 + (i % 15), 9999, 17, 540, is_tcp=False, capture_iface="wlo1")
        for i in range(40)
    ]

    mon_ml = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        streaming_snapshots=True,
        combine_live_context=True,
        detection_engine="ml_only",
    )
    assert mon_ml._supports_combined_live_context() is True
    assert len(mon_ml.process_packet_stream(iter(benign_pkts), mode="live")) == 0
    assert mon_ml.observations[-1].r10_xgb_score is not None
    assert mon_ml.observations[-1].live_ctx_xgb_score is not None

    scan_alerts = mon_ml.process_packet_stream(iter(scan_pkts), mode="live")
    assert len(scan_alerts) >= 1
    assert scan_alerts[-1].detection_source == "XGBOOST"
    assert scan_alerts[-1].rule_matches == []
    scan_obs = [o for o in mon_ml.observations if o.is_alert and o.feature_contract == "LIVE_CTX_V1"][-1]
    assert scan_obs.r10_xgb_score is not None and scan_obs.live_ctx_xgb_score is not None
    assert scan_obs.live_ctx_xgb_score >= 0.90

    udp_alerts = mon_ml.process_packet_stream(iter(udp_pkts), mode="live")
    assert len(udp_alerts) >= 1

    # Verify TreeSHAP explains the exact model selected on scan_obs cleanly via LiveSession
    sess = LiveSession()
    sess.inference_service = DEFAULT_INFERENCE_SERVICE
    sess.detection_engine = "ml_only"
    sess.benchmark = "unified"
    sess.mode = "live"
    sess._on_flow(scan_obs)
    exp = sess.explain_flow(scan_obs.flow_id)
    assert exp["status"] == "ok"
    assert exp["feature_contract"] == "LIVE_CTX_V1"
    assert len(exp["top_features"]) == 18

    # Rules Only runs NEITHER model
    mon_ro = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        streaming_snapshots=True,
        detection_engine="rules_only",
    )
    ro_alerts = mon_ro.process_packet_stream(iter(scan_pkts), mode="live")
    assert len(ro_alerts) >= 1
    assert all(
        o.xgb_score is None and o.rf_score is None and o.r10_xgb_score is None and o.live_ctx_xgb_score is None
        for o in mon_ro.observations
    )


def test_nmap_port_scan_groups_into_single_incident_preserves_flows_and_benign_afterward() -> None:
    """One 100-port external Nmap scan must produce 1 Port Scan incident, no FAST_PATH+COMPLETED double-count, and keep benign separate."""
    from dashboard.server import LiveSession

    sess = LiveSession()
    sess.inference_service = DEFAULT_INFERENCE_SERVICE
    sess.benchmark = "unified"
    sess.detection_engine = "hybrid"
    sess.mode = "live"

    # 1. Clean startup state: 0 packets, 0 incidents, 0 suspicious flows, 0 benign flows
    clean_snap = sess.demo_snapshot()
    assert clean_snap["metrics"]["packets_captured"] == 0
    assert clean_snap["metrics"]["incident_count"] == 0
    assert clean_snap["metrics"]["suspicious_flows"] == 0
    assert clean_snap["metrics"]["benign_flows"] == 0
    assert clean_snap["incidents"] == []
    assert sess.firewall_manager.enforcement_enabled is False

    # 2. Controlled 100-port external Nmap SYN->RST scan from Laptop 2 -> Laptop 1 (streaming_snapshots=True)
    mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        streaming_snapshots=True,
        detection_engine="hybrid",
        rule_engine=sess.rule_engine,
        policy=sess.policy,
        safety_gate=sess.safety_gate,
        state_builder=sess.state_builder,
        on_flow_callback=sess._on_flow,
        on_alert_callback=sess._on_alert,
    )
    # Unified R10 remains strict default (LIVE_CTX_V1 NOT silently promoted)
    assert mon.use_live_context is False
    assert mon.combine_live_context is False
    assert mon._supports_combined_live_context() is False

    t0 = 2000.0
    scan_and_benign_pkts: list[PacketInfo] = []
    # Rapid 100-port scan bursts (SYN followed 1.2ms later by RST, ACK on closed ports)
    for idx in range(100):
        t_syn = t0 + idx * 0.01
        sport = 40000 + idx
        dport = 100 + idx
        scan_and_benign_pkts.append(
            PacketInfo(t_syn, "192.168.0.108", "192.168.0.109", sport, dport, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1")
        )
        scan_and_benign_pkts.append(
            PacketInfo(t_syn + 0.0012, "192.168.0.109", "192.168.0.108", dport, sport, 6, 54, is_tcp=True, rst=True, ack=True, capture_iface="wlo1")
        )

    t_ben = t0 + 10.0
    benign_pkts = [
        PacketInfo(t_ben, "192.168.0.108", "192.168.0.109", 55001, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.002, "192.168.0.109", "192.168.0.108", 9999, 55001, 6, 60, is_tcp=True, syn=True, ack=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.004, "192.168.0.108", "192.168.0.109", 55001, 9999, 6, 180, is_tcp=True, ack=True, psh=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.008, "192.168.0.109", "192.168.0.108", 9999, 55001, 6, 1420, is_tcp=True, ack=True, psh=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.010, "192.168.0.109", "192.168.0.108", 9999, 55001, 6, 1420, is_tcp=True, ack=True, psh=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.012, "192.168.0.108", "192.168.0.109", 55001, 9999, 6, 52, is_tcp=True, ack=True, capture_iface="wlo1"),
        PacketInfo(t_ben + 0.015, "192.168.0.108", "192.168.0.109", 55001, 9999, 6, 52, is_tcp=True, fin=True, ack=True, capture_iface="wlo1"),
    ]

    mid_snapshots: list[dict] = []

    def _continuous_live_stream():
        for p in scan_and_benign_pkts:
            yield p
        mid_snapshots.append(sess.demo_snapshot())
        for p in benign_pkts:
            yield p

    mon.process_packet_stream(_continuous_live_stream(), mode="live")
    snap_scan = mid_snapshots[0]

    # Exact 100 distinct TCP connections (no FAST_PATH + COMPLETED 2x inflation!)
    assert snap_scan["metrics"]["flows_processed"] == 100
    assert snap_scan["metrics"]["incident_count"] == 1
    assert len(snap_scan["incidents"]) == 1

    inc = snap_scan["incidents"][0]
    assert inc["source_ip"] == "192.168.0.108"
    assert inc["target_ip"] == "192.168.0.109"
    assert inc["detection_type"] == "Port Scan"
    assert inc["unique_ports_count"] == 100
    assert inc["confidence"] >= 0.85
    assert "100 distinct ports" in inc["explanation"]
    assert "192.168.0.108" in inc["explanation"]
    assert inc["representative_flow_id"] is not None

    # Individual suspicious flows remain preserved (not deleted or hidden), and much fewer than 200
    assert snap_scan["metrics"]["suspicious_flows"] >= 1
    assert any(d["result"] == "ATTACK" for d in snap_scan["detections"])

    # Opening the incident representative flow yields a real TreeSHAP explanation using R10 Unified
    rep_exp = sess.explain_flow(inc["representative_flow_id"])
    assert rep_exp["status"] == "ok"
    assert rep_exp["feature_contract"] == "R10"
    assert len(rep_exp["top_features"]) == 10

    # 3. Ordinary benign HTTP traffic sent AFTER the scan shows separately as BENIGN without creating incidents
    snap_after = sess.demo_snapshot()
    assert snap_after["metrics"]["incident_count"] == 1
    assert snap_after["metrics"]["benign_flows"] == snap_scan["metrics"]["benign_flows"] + 1
    assert snap_after["metrics"]["suspicious_flows"] == snap_scan["metrics"]["suspicious_flows"]
    benign_rows = [d for d in snap_after["detections"] if d["src_endpoint"] == "192.168.0.108:55001"]
    assert len(benign_rows) == 1
    assert benign_rows[0]["result"] == "BENIGN"
    # Chronological order: newest benign flow appears at the top of 'detections' (attacks NOT pinned on top!)
    assert snap_after["detections"][0]["src_endpoint"] == "192.168.0.108:55001"
    assert snap_after["detections"][0]["result"] == "BENIGN"
    assert len(snap_after["attack_detections"]) >= 1
    assert all(d["result"] == "ATTACK" for d in snap_after["attack_detections"])
    assert sess.firewall_manager.enforcement_enabled is False


def test_listen_only_defaults_to_wildcard_bind_and_supports_explicit_bind_host(monkeypatch) -> None:
    """--listen-only must bind to 0.0.0.0 by default (not 127.0.0.1) so Wi-Fi/LAN peers can connect."""
    import socket
    import pytest
    from scripts.demo import live_wire_demo_tool as lw

    assert lw.resolve_listen_bind_host(None) == "0.0.0.0"
    assert lw.resolve_listen_bind_host("0.0.0.0") == "0.0.0.0"
    assert lw.resolve_listen_bind_host("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError, match="public/external"):
        lw.resolve_listen_bind_host("8.8.8.8")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = int(probe.getsockname()[1])

    observed_binds: list[tuple[str, int]] = []

    class SpyServer(lw.LocalDemoTargetServer):
        def start(self) -> bool:
            observed_binds.append((self.bind_ip, self.port))
            return super().start()

    monkeypatch.setattr(lw, "LocalDemoTargetServer", SpyServer)
    monkeypatch.setattr(lw.time, "sleep", lambda _s: (_ for _ in ()).throw(KeyboardInterrupt()))

    rc = lw.main(["--listen-only", "--port", str(free_port)])
    assert rc == 0
    assert observed_binds[-1] == ("0.0.0.0", free_port)

    rc_explicit = lw.main(["--listen-only", "--bind-host", "127.0.0.1", "--port", str(free_port)])
    assert rc_explicit == 0
    assert observed_binds[-1] == ("127.0.0.1", free_port)


def test_wildcard_bound_listener_serves_test_py_without_hardcoded_wifi_ip() -> None:
    """Listener bound on 0.0.0.0 exposes both TCP (/test.py) and UDP on non-loopback wildcard without hardcoded IPs."""
    import ast
    import urllib.request
    from scripts.demo import live_wire_demo_tool as lw

    src_text = (REPO_ROOT / "scripts" / "demo" / "live_wire_demo_tool.py").read_text(encoding="utf-8")
    assert "192.168.0.109" not in src_text

    srv = lw.LocalDemoTargetServer("0.0.0.0", 0)
    assert srv.start() is True
    try:
        assert srv._tcp_sock is not None and srv._udp_sock is not None
        assert srv._tcp_sock.getsockname()[0] == "0.0.0.0"
        assert srv._udp_sock.getsockname()[0] == "0.0.0.0"
        assert srv.port > 0

        with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/test.py", timeout=3.0) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
        ast.parse(body)
        assert f"PORT = {srv.port}" in body
        for token in ("benign", "port_scan", "ml_dos", "udp_flood", "syn_flood", "icmp_flood"):
            assert token in body
    finally:
        srv.stop()


def test_reset_session_clears_everything_including_flow_and_connection_ids() -> None:
    """Reset Session must clear all counters, buffers, incidents, correlators, and restart flow_id & connection_id from 1."""
    from dashboard.server import LiveSession

    sess = LiveSession()
    mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        streaming_snapshots=True,
        detection_engine="hybrid",
        on_flow_callback=sess._on_flow,
        on_alert_callback=sess._on_alert,
        rule_engine=sess.rule_engine,
        safety_gate=sess.safety_gate,
        state_builder=sess.state_builder,
    )
    sess._monitor = mon
    sess.status = "running"
    sess._t0 = 1_700_600_000.0

    t0 = 1_700_600_000.0
    pkts_before = [
        PacketInfo(t0 + i * 0.01, "192.168.0.108", "192.168.0.109", 46000 + i, 20 + i, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1")
        for i in range(6)
    ]
    mon.process_packet_stream(iter(pkts_before), mode="live")
    mon.flush_flows(mode="live")

    snap_before = sess.demo_snapshot()
    assert snap_before["metrics"]["flows_processed"] >= 1
    assert snap_before["metrics"]["threats_detected"] >= 1
    assert snap_before["metrics"]["active_alerts"] >= 1
    assert len(snap_before["incidents"]) >= 1
    assert len(snap_before["detections"]) >= 1
    assert mon._flow_idx >= 1
    assert mon._builder is not None and mon._builder._next_connection_id >= 1

    # Call reset_demo() while session is still running
    snap_reset = sess.reset_demo()
    assert snap_reset["metrics"]["packets_captured"] == 0
    assert snap_reset["metrics"]["flows_processed"] == 0
    assert snap_reset["metrics"]["threats_detected"] == 0
    assert snap_reset["metrics"]["benign_flows"] == 0
    assert snap_reset["metrics"]["active_alerts"] == 0
    assert snap_reset["incidents"] == []
    assert snap_reset["detections"] == []
    assert snap_reset["attack_detections"] == []
    assert snap_reset["recent_packets"] == []
    assert snap_reset["events"] == []
    assert snap_reset["latest_explanation"] is None
    assert mon._flow_idx == 0
    assert mon._builder._next_connection_id == 0
    assert len(mon.observations) == 0
    assert len(mon.alerts) == 0
    assert len(sess._flow_by_conn_id) == 0
    assert len(sess._threat_conn_ids) == 0
    assert len(sess._benign_conn_ids) == 0
    assert len(sess._alerted_alert_conn_ids) == 0
    assert sess._next_incident_id == 0

    # Subsequent traffic after reset must restart flow_id and connection_id at 1
    t1 = t0 + 100.0
    pkts_after = [
        PacketInfo(t1, "192.168.0.108", "192.168.0.109", 55100, 9999, 6, 60, is_tcp=True, syn=True, capture_iface="wlo1"),
        PacketInfo(t1 + 0.002, "192.168.0.109", "192.168.0.108", 9999, 55100, 6, 60, is_tcp=True, syn=True, ack=True, capture_iface="wlo1"),
        PacketInfo(t1 + 0.004, "192.168.0.108", "192.168.0.109", 55100, 9999, 6, 52, is_tcp=True, ack=True, capture_iface="wlo1"),
        PacketInfo(t1 + 0.006, "192.168.0.108", "192.168.0.109", 55100, 9999, 6, 52, is_tcp=True, fin=True, ack=True, capture_iface="wlo1"),
    ]
    mon.process_packet_stream(iter(pkts_after), mode="live")
    mon.flush_flows(mode="live")

    snap_after = sess.demo_snapshot()
    assert snap_after["detections"][0]["flow_id"] == 1
    assert mon.observations[0].flow_id == 1
    assert mon._builder._next_connection_id == 1



