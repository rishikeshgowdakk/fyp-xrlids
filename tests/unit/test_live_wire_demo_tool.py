"""Unit tests for the live lo & wlo1 demonstration testing harness (`live_wire_demo_tool.py`)."""

from __future__ import annotations

from pathlib import Path
import socket
import sys

import pytest
import torch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.demo.live_wire_demo_tool import (
    LocalDemoTargetServer,
    run_benign_http,
    validate_live_demo_target,
)
from xrlids.demo.live_lab import LiveLabMonitor, classify_capture_provenance
from xrlids.demo.pcap import PacketInfo
from xrlids.models.inference_service import DEFAULT_INFERENCE_SERVICE
from xrlids.response.dqn.network import DuelingQNetwork
from xrlids.response.safety import DeterministicSafetyGate
from xrlids.response.state import StateBuilder
from xrlids.rules.engine import RuleEngine


def _load_dqn_policy() -> DuelingQNetwork:
    ckpt = torch.load("models/dqn/dqn_4action_best.pt", map_location="cpu", weights_only=False)
    net = DuelingQNetwork(input_dim=6, action_dim=4)
    net.load_state_dict(ckpt["online_net_state_dict"])
    net.eval()
    return net


def test_target_safety_validation_blocks_public_ips_and_dashboard_port() -> None:
    assert validate_live_demo_target("lo", 9999) == "127.0.0.1"
    assert validate_live_demo_target("127.0.0.1", 9999) == "127.0.0.1"
    assert validate_live_demo_target("192.168.0.109", 9999) == "192.168.0.109"

    with pytest.raises(ValueError, match="SAFETY BLOCK"):
        validate_live_demo_target("8.8.8.8", 9999)

    with pytest.raises(ValueError, match="SAFETY BLOCK"):
        validate_live_demo_target("1.1.1.1", 80)

    with pytest.raises(ValueError, match="dashboard HTTP port"):
        validate_live_demo_target("127.0.0.1", 8000, dashboard_port=8000)


def test_local_demo_target_server_end_to_end_loopback() -> None:
    import urllib.request

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]

    srv = LocalDemoTargetServer("127.0.0.1", free_port)
    assert srv.start() is True
    try:
        completed = run_benign_http("127.0.0.1", free_port, flows=2)
        assert completed == 2

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{free_port}/test.py", timeout=2.0) as resp:
            script_src = resp.read().decode("utf-8")
        assert f'TARGET = "127.0.0.1"' in script_src
        assert f"PORT = {free_port}" in script_src
        compile(script_src, "<remote_test_py>", "exec")
    finally:
        srv.stop()


def test_live_profiles_trigger_xgboost_rules_dueling_dqn_and_safety_shield() -> None:
    policy = _load_dqn_policy()
    safety_gate = DeterministicSafetyGate(
        critical_hosts=frozenset({"192.168.0.109"})  # Simulate protected wlo1 host IP
    )

    # Trajectory A: Benign HTTP followed by ML Slow-HTTP DoS -> ALLOW then proportional RATE_LIMIT
    monitor_graduated = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        rule_engine=RuleEngine(),
        policy=policy,
        safety_gate=safety_gate,
        state_builder=StateBuilder(),
        streaming_snapshots=True,
        detection_engine="hybrid",
    )

    t0 = 1000.0

    def _graduated_stream():
        # 1. Benign HTTP flow on lo (127.0.0.1) -> BENIGN + DQN ALLOW
        yield PacketInfo(t0, "127.0.0.1", "127.0.0.1", 51000, 9999, 6, 60, is_tcp=True, syn=True)
        yield PacketInfo(t0 + 0.001, "127.0.0.1", "127.0.0.1", 9999, 51000, 6, 60, is_tcp=True, syn=True, ack=True)
        yield PacketInfo(t0 + 0.002, "127.0.0.1", "127.0.0.1", 51000, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t0 + 0.004, "127.0.0.1", "127.0.0.1", 51000, 9999, 6, 180, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t0 + 0.008, "127.0.0.1", "127.0.0.1", 9999, 51000, 6, 1420, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t0 + 0.009, "127.0.0.1", "127.0.0.1", 9999, 51000, 6, 1420, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t0 + 0.010, "127.0.0.1", "127.0.0.1", 51000, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t0 + 0.015, "127.0.0.1", "127.0.0.1", 51000, 9999, 6, 52, is_tcp=True, fin=True, ack=True)

        # 2. ML Slow-HTTP DoS on lo (127.0.0.1) -> Unified XGBoost >= 0.90 + DQN RATE_LIMIT
        t1 = t0 + 1.0
        yield PacketInfo(t1, "127.0.0.1", "127.0.0.1", 51001, 9999, 6, 60, is_tcp=True, syn=True)
        yield PacketInfo(t1 + 0.001, "127.0.0.1", "127.0.0.1", 9999, 51001, 6, 60, is_tcp=True, syn=True, ack=True)
        yield PacketInfo(t1 + 0.002, "127.0.0.1", "127.0.0.1", 51001, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t1 + 0.004, "127.0.0.1", "127.0.0.1", 51001, 9999, 6, 360, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t1 + 0.006, "127.0.0.1", "127.0.0.1", 9999, 51001, 6, 927, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t1 + 0.007, "127.0.0.1", "127.0.0.1", 51001, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t1 + 6.200, "127.0.0.1", "127.0.0.1", 51001, 9999, 6, 52, is_tcp=True, fin=True, ack=True)

    alerts_a = monitor_graduated.process_packet_stream(_graduated_stream(), mode="live")
    obs_a = list(monitor_graduated.observations)

    benign_obs = [o for o in obs_a if o.src_endpoint == "127.0.0.1:51000" and not o.is_partial]
    assert len(benign_obs) == 1
    assert benign_obs[0].prediction_label == "BENIGN"
    assert benign_obs[0].dqn_action == "ALLOW"
    assert benign_obs[0].enforced_action == "ALLOW"

    slow_alerts = [a for a in alerts_a if a.src_endpoint == "127.0.0.1:51001" and not a.is_partial]
    assert len(slow_alerts) == 1
    assert slow_alerts[0].xgb_score is not None and slow_alerts[0].xgb_score >= 0.90
    assert slow_alerts[0].dqn_action == "RATE_LIMIT"
    assert slow_alerts[0].enforced_action == "RATE_LIMIT"

    # Trajectory B: Direct DDoS attack burst -> DQN ISOLATE enforced on lo/peer, overridden to ALERT on protected wlo1 IP
    monitor_ddos = LiveLabMonitor(
        inference_service=DEFAULT_INFERENCE_SERVICE,
        benchmark="unified",
        rule_engine=RuleEngine(),
        policy=policy,
        safety_gate=DeterministicSafetyGate(critical_hosts=frozenset({"192.168.0.109"})),
        state_builder=StateBuilder(),
        streaming_snapshots=True,
        detection_engine="hybrid",
    )

    def _ddos_stream():
        # Direct ML HTTP DoS on lo (127.0.0.1) -> N_alert=1.0 -> DQN ISOLATE enforced
        yield PacketInfo(t0, "127.0.0.1", "127.0.0.1", 52001, 9999, 6, 60, is_tcp=True, syn=True)
        yield PacketInfo(t0 + 0.001, "127.0.0.1", "127.0.0.1", 9999, 52001, 6, 60, is_tcp=True, syn=True, ack=True)
        yield PacketInfo(t0 + 0.002, "127.0.0.1", "127.0.0.1", 52001, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t0 + 0.004, "127.0.0.1", "127.0.0.1", 52001, 9999, 6, 360, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t0 + 0.006, "127.0.0.1", "127.0.0.1", 9999, 52001, 6, 927, is_tcp=True, ack=True, psh=True)
        yield PacketInfo(t0 + 0.007, "127.0.0.1", "127.0.0.1", 52001, 9999, 6, 52, is_tcp=True, ack=True)
        yield PacketInfo(t0 + 6.200, "127.0.0.1", "127.0.0.1", 52001, 9999, 6, 52, is_tcp=True, fin=True, ack=True)

        # Direct Volumetric Flood from protected wlo1 IP (192.168.0.109) -> DQN ISOLATE overridden to ALERT
        t3 = t0 + 10.0
        for i in range(25):
            yield PacketInfo(t3 + i * 0.001, "192.168.0.109", "192.168.0.109", 45001, 9999, 6, 200, is_tcp=True, syn=True)
        yield PacketInfo(t3 + 0.030, "192.168.0.109", "192.168.0.109", 45001, 9999, 6, 60, is_tcp=True, rst=True)

    alerts_b = monitor_ddos.process_packet_stream(_ddos_stream(), mode="live")

    lo_iso = [a for a in alerts_b if a.src_endpoint == "127.0.0.1:52001" and not a.is_partial]
    assert len(lo_iso) == 1
    assert lo_iso[0].xgb_score is not None and lo_iso[0].xgb_score >= 0.90
    assert lo_iso[0].dqn_action == "ISOLATE"
    assert lo_iso[0].enforced_action == "ISOLATE"
    assert lo_iso[0].safety_override is False

    wlo_alerts = [a for a in alerts_b if a.src_endpoint == "192.168.0.109:45001"]
    assert len(wlo_alerts) >= 1
    assert wlo_alerts[0].dqn_action == "ISOLATE"
    assert wlo_alerts[0].enforced_action == "ALERT"
    assert wlo_alerts[0].safety_override is True


def test_capture_provenance_strict_separation_and_mdns_fallback() -> None:
    local_ips = {"127.0.0.1", "::1", "192.168.0.109"}

    # External peer on wlo1 -> EXTERNAL_WIFI
    assert (
        classify_capture_provenance(
            mode="live",
            capture_iface="wlo1",
            src_ip="192.168.0.155",
            dst_ip="192.168.0.109",
            local_host_ips=local_ips,
        )
        == "EXTERNAL_WIFI"
    )
    # Loopback interface or 127.0.0.1 or same-host-to-same-host -> LOOPBACK (never EXTERNAL_WIFI)
    assert (
        classify_capture_provenance(
            mode="live",
            capture_iface="lo",
            src_ip="127.0.0.1",
            dst_ip="127.0.0.1",
            local_host_ips=local_ips,
        )
        == "LOOPBACK"
    )
    assert (
        classify_capture_provenance(
            mode="live",
            capture_iface="lo",
            src_ip="192.168.0.109",
            dst_ip="192.168.0.109",
            local_host_ips=local_ips,
        )
        == "LOOPBACK"
    )
    # Simulator and PCAP modes -> SIMULATOR / PCAP_REPLAY
    assert classify_capture_provenance(mode="isolated_lab", src_ip="10.200.1.2", dst_ip="10.200.1.3") == "SIMULATOR"
    assert classify_capture_provenance(mode="pcap", capture_iface="pcap", src_ip="172.31.69.25") == "PCAP_REPLAY"

    # Unresolvable mDNS hostname produces explicit numeric-IP fallback guidance
    with pytest.raises(ValueError, match="numeric private LAN IPv4"):
        validate_live_demo_target("nonexistent-xrlids-peer-99999.local", 9999)


def test_run_sh_never_kills_unrelated_port_owner() -> None:
    import subprocess

    # Bind an unrelated Python socket (NOT dashboard/server.py) on an ephemeral port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dummy:
        dummy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        dummy.bind(("127.0.0.1", 0))
        dummy.listen(1)
        port = dummy.getsockname()[1]

        proc = subprocess.run(
            [str(REPO_ROOT / "run.sh"), "dashboard", str(port)],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        assert proc.returncode == 1
        assert "occupied by non-XRL-IDARS process" in proc.stderr

