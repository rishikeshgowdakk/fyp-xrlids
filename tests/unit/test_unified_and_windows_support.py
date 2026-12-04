"""Regression tests for Unified Cross-Dataset Model, Combined PCAP, Windows Compatibility,
and End-to-End Live Attack Detection (ML + Rule Engine + TreeSHAP + Dueling DQN + Safety Gate).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))


def test_profiler_works_without_posix_resource_module():
    """Ensure profiler works cleanly on Windows where POSIX `resource` does not exist."""
    from xrlids.utils import profiler

    with mock.patch.object(profiler, "resource", None):
        peak = profiler.get_peak_rss_mib()
        curr = profiler.get_current_rss_mib()
        assert isinstance(peak, float) and peak >= 0.0
        assert isinstance(curr, float) and curr >= 0.0
        with profiler.ResourceProfiler() as rp:
            _ = sum(range(100))
        d = rp.to_dict()
        assert d["duration_s"] >= 0.0
        assert d["cpu_count"] >= 1


def test_windows_privilege_guards_do_not_crash():
    """Verify Windows code paths in capture and privileged_runner never raise AttributeError."""
    from xrlids.capture.scapy_service import ScapyCaptureService
    from xrlids.demo import privileged_runner
    from xrlids.live.capture import _detect_local_ipv4

    ip = _detect_local_ipv4()
    assert isinstance(ip, str) and len(ip.split(".")) == 4

    with mock.patch.object(sys, "platform", "win32"):
        # Without windll on Linux, helper must gracefully return False instead of crashing
        perm = ScapyCaptureService.check_permissions()
        assert isinstance(perm, bool)
        ok, msg = ScapyCaptureService.check_raw_capture_permission()
        assert isinstance(ok, bool) and isinstance(msg, str)

    with mock.patch.object(os, "geteuid", None, create=True):
        # Ensure hasattr check handles non-POSIX gracefully
        orig_hasattr = hasattr
        with mock.patch("builtins.hasattr", side_effect=lambda obj, name: False if (obj is os and name == "geteuid") else orig_hasattr(obj, name)):
            res = privileged_runner.privileged_netns_cmd_runner(["ip", "netns", "list"])
            assert res.returncode == 1
            assert "Windows" in res.stderr


def test_combined_pcap_exists_and_contains_mixed_traffic():
    """Verify combined_traffic.pcap contains both TCP and UDP flows across multiple IPs."""
    from xrlids.demo.pcap import PcapReader

    pcap_path = REPO_ROOT / "data" / "demo" / "combined_traffic.pcap"
    assert pcap_path.exists(), f"Missing combined PCAP at {pcap_path}"

    pkts = list(PcapReader(pcap_path).read_packets())
    assert len(pkts) >= 200
    protos = {p.protocol for p in pkts}
    assert 6 in protos and 17 in protos
    src_ips = {p.src_ip for p in pkts}
    # Includes benign LAN, CIC-IDS2017 attacker range (172.16.0.x), and CSE-2018 attacker range (18.219.x.x)
    assert any(ip.startswith("172.16.0.") for ip in src_ips)
    assert any(ip.startswith("18.219.") for ip in src_ips)


def test_unified_model_end_to_end_live_ddos_and_dqn_escalation():
    """Simulate an external laptop launching DDoS/SYN/UDP/PortScan against this host and
    verify Unified XGBoost + Rule Engine + TreeSHAP + Dueling DQN + Safety Gate all work in place.
    """
    unified_xgb = REPO_ROOT / "models" / "xgboost" / "xgboost_unified.json"
    if not unified_xgb.exists():
        pytest.skip("Unified model not trained yet")

    import torch
    from xrlids.demo.live_lab import LiveLabMonitor
    from xrlids.demo.pcap import PcapReader
    from xrlids.models.inference_service import UnifiedInferenceService
    from xrlids.response.dqn.network import DuelingQNetwork
    from xrlids.response.safety import DeterministicSafetyGate
    from xrlids.response.state import StateBuilder
    from xrlids.response.types import ActionSpaceMode
    from xrlids.rules.engine import RuleEngine

    svc = UnifiedInferenceService(repo_root=REPO_ROOT)
    ckpt = torch.load(REPO_ROOT / "models" / "dqn" / "dqn_4action_best.pt", map_location="cpu", weights_only=False)
    sd = ckpt.get("online_net_state_dict", ckpt.get("model_state_dict", ckpt))
    policy = DuelingQNetwork(6, 4)
    policy.load_state_dict(sd)
    policy.eval()

    obs_list = []
    alerts = []
    monitor = LiveLabMonitor(
        inference_service=svc,
        alert_threshold=0.50,
        on_flow_callback=lambda o: obs_list.append(o),
        on_alert_callback=lambda a: alerts.append(a),
        rule_engine=RuleEngine(),
        policy=policy,
        safety_gate=DeterministicSafetyGate(action_mode=ActionSpaceMode.FOUR_ACTION),
        state_builder=StateBuilder(alert_threshold=0.50),
        benchmark="unified",
        streaming_snapshots=True,
    )

    pcap_path = REPO_ROOT / "data" / "demo" / "combined_traffic.pcap"
    pkts = list(PcapReader(pcap_path).read_packets())
    monitor.process_packet_stream(iter(pkts), mode="pcap")

    assert len(obs_list) >= 8, f"Expected >= 8 flow observations, got {len(obs_list)}"
    assert len(alerts) >= 4, f"Expected >= 4 detected attack alerts, got {len(alerts)}"

    # Confirm both benign clearances and attack detections occurred
    benign_obs = [o for o in obs_list if not o.is_alert]
    attack_obs = [o for o in obs_list if o.is_alert]
    assert len(benign_obs) >= 1, "Expected benign flows to pass without false alarms"
    assert len(attack_obs) >= 4, "Expected real attacks to be flagged"

    # Confirm Dueling DQN actually escalated (non-ALLOW mitigation action proposed & enforced)
    escalated = [o for o in attack_obs if o.dqn_action in ("ALERT", "RATE_LIMIT", "ISOLATE")]
    assert len(escalated) >= 1, f"Expected Dueling DQN to escalate on attacks, actions={[o.dqn_action for o in attack_obs]}"

    # Confirm Native XGBoost TreeSHAP explanation works on unified model
    sample_attack = attack_obs[0]
    exp = svc.explain_xgb_flow(sample_attack.features, benchmark="unified")
    assert len(exp["features"]) == 10
    assert "UNIFIED" in exp["explainer_model"].upper()


def test_detection_engine_modes_and_official_raw_pcap_alias():
    """Verify hybrid, ml_only, and rules_only isolation on real raw packets and official_raw alias."""
    raw_slice = REPO_ROOT / "data" / "demo" / "cse2018_official_raw_slice.pcap"
    if not raw_slice.exists():
        pytest.skip("Official raw PCAP slice not present")

    from dashboard.server import DashboardHandler, LiveSession
    from xrlids.demo.live_lab import LiveLabMonitor
    from xrlids.demo.pcap import PcapReader
    from xrlids.models.inference_service import DEFAULT_INFERENCE_SERVICE

    # Verify HTTP safety helper allows official_raw shorthand
    dummy = DashboardHandler.__new__(DashboardHandler)
    assert dummy._is_safe_pcap_path("official_raw") is True

    # Verify LiveSession on-the-fly detection_engine switching
    sess = LiveSession()
    assert sess.set_detection_engine("ml_only")["detection_engine"] == "ml_only"
    assert sess.set_detection_engine("rules_only")["detection_engine"] == "rules_only"
    assert sess.set_detection_engine("hybrid")["detection_engine"] == "hybrid"
    assert "error" in sess.set_detection_engine("bogus")

    pkts = list(PcapReader(raw_slice).read_packets())[:2500]
    ml_mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        idle_timeout_s=15.0,
        streaming_snapshots=False,
        detection_engine="ml_only",
    )
    ml_mon.process_packet_stream(iter(pkts), mode="pcap")
    assert len(ml_mon.alerts) >= 20
    assert all(a.detection_source == "XGBOOST" and not a.rule_matches for a in ml_mon.alerts)

    rule_mon = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        idle_timeout_s=15.0,
        streaming_snapshots=False,
        detection_engine="rules_only",
    )
    rule_mon.process_packet_stream(iter(pkts), mode="pcap")
    assert len(rule_mon.alerts) >= 20
    assert all(a.detection_source == "RULE" and bool(a.rule_matches) for a in rule_mon.alerts)

