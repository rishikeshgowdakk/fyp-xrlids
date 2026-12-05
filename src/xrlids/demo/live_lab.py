"""Observational-only live lab monitor for real-time intrusion alerting.

Strictly observational: monitors network interfaces or packet streams,
accumulates flows, runs model inference, records per-flow observations,
and emits alerts on attack detections.
NEVER mutates system firewall rules, routing tables, or iptables.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Generator, Iterable, Mapping

from xrlids.demo.flow import Flow, FlowBuilder
from xrlids.demo.pcap import PacketInfo, parse_packet_bytes
from xrlids.demo.replay import FlowPredictionEvent, ReplayEngine
from xrlids.features.live_context import LiveContextExtractor
from xrlids.rules.engine import RuleEngine

logger = logging.getLogger(__name__)


import time

@dataclass
class AlertEvent:
    """Security alert emitted on attack detection."""

    timestamp: str
    flow_id: int
    alert_level: str  # "HIGH", "MEDIUM", "LOW"
    confidence: float
    src_endpoint: str
    dst_endpoint: str
    protocol: str
    packet_count: int
    duration_ms: float
    details: dict[str, float]
    ground_truth: str = "UNKNOWN"
    mode: str = "live"  # "live", "pcap", "dataset", "sample"
    deduplicated: bool = False
    rule_triggered: bool = False
    rule_matches: list[str] = field(default_factory=list)
    detection_source: str = "XGBOOST"  # "XGBOOST", "RF", "RF+LSTM_FUSION", "RULE", "HYBRID"
    xgb_score: float | None = None
    rf_score: float | None = None
    lstm_score: float | None = None
    fusion_score: float | None = None
    dqn_action: str | None = None
    enforced_action: str | None = None
    safety_override: bool = False
    override_reason: str | None = None
    stage_latencies_ms: dict[str, float] = field(default_factory=dict)
    is_partial: bool = False
    flow_stage: str = "COMPLETED"  # "FAST_PATH" | "MID_FLOW" | "COMPLETED"
    snapshot_seq: int = 0
    confirmation_state: str = "CONFIRMED"
    causal_state: list[float] | None = None
    dqn_q_values: list[float] | None = None
    hybrid_threat_score: float | None = None
    source_ip: str = ""
    capture_iface: str = ""
    capture_provenance: str = ""  # "EXTERNAL_WIFI" | "LOOPBACK" | "SIMULATOR" | "PCAP_REPLAY"
    detection_engine: str = "hybrid"
    benchmark: str = "unified"
    feature_contract: str = "R10"
    model_name: str | None = None
    r10_xgb_score: float | None = None
    live_ctx_xgb_score: float | None = None
    connection_id: int = 0
    rule_details: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class FlowObservation:
    """Per-flow observation record for every completed flow or active streaming snapshot."""

    timestamp: str
    flow_id: int
    src_endpoint: str
    dst_endpoint: str
    protocol: str
    packet_count: int
    duration_ms: float
    attack_score: float
    prediction_class: int
    prediction_label: str  # "BENIGN" or "ATTACK" at the research threshold
    is_alert: bool
    ground_truth: str = "UNKNOWN"
    features: dict[str, float] | None = None
    mode: str = "live"  # "live", "pcap", "dataset", "sample"
    is_simulated: bool = False
    rule_triggered: bool = False
    rule_matches: list[str] = field(default_factory=list)
    detection_source: str = "NONE"  # "XGBOOST", "RF", "RF+LSTM_FUSION", "RULE", "HYBRID", "NONE"
    xgb_score: float | None = None
    rf_score: float | None = None
    lstm_score: float | None = None
    fusion_score: float | None = None
    dqn_action: str | None = None
    enforced_action: str | None = None
    safety_override: bool = False
    override_reason: str | None = None
    stage_latencies_ms: dict[str, float] = field(default_factory=dict)
    is_partial: bool = False
    flow_stage: str = "COMPLETED"  # "FAST_PATH" | "MID_FLOW" | "COMPLETED"
    snapshot_seq: int = 0
    confirmation_state: str = "BENIGN"  # "CONFIRMED" | "MONITORING_HYSTERESIS" | "BENIGN"
    causal_state: list[float] | None = None
    dqn_q_values: list[float] | None = None
    hybrid_threat_score: float | None = None
    source_ip: str = ""
    capture_iface: str = ""
    capture_provenance: str = ""  # "EXTERNAL_WIFI" | "LOOPBACK" | "SIMULATOR" | "PCAP_REPLAY"
    detection_engine: str = "hybrid"
    benchmark: str = "unified"
    feature_contract: str = "R10"
    model_name: str | None = None
    r10_xgb_score: float | None = None
    live_ctx_xgb_score: float | None = None
    connection_id: int = 0
    rule_details: list[dict[str, Any]] = field(default_factory=list)


def classify_capture_provenance(
    *,
    mode: str,
    capture_iface: str = "",
    src_ip: str = "",
    dst_ip: str = "",
    is_simulated: bool = False,
    local_host_ips: set[str] | None = None,
) -> str:
    """Classify packet/flow origin into EXTERNAL_WIFI, LOOPBACK, SIMULATOR, or PCAP_REPLAY."""
    m = (mode or "").strip().lower()
    ifc = (capture_iface or "").strip().lower()
    s_ip = (src_ip or "").strip()
    d_ip = (dst_ip or "").strip()

    if m == "pcap" or ifc == "pcap":
        return "PCAP_REPLAY"
    if is_simulated or m in ("isolated_lab", "sample", "dataset") or ifc == "simulator":
        return "SIMULATOR"
    if (
        ifc in ("lo", "loopback")
        or s_ip.startswith("127.")
        or d_ip.startswith("127.")
        or s_ip == "::1"
        or d_ip == "::1"
        or (local_host_ips and s_ip in local_host_ips and d_ip in local_host_ips)
    ):
        return "LOOPBACK"
    return "EXTERNAL_WIFI"


def _is_benign_lan_multicast_noise(flow: Flow) -> bool:
    """Identify standard LAN multicast/broadcast discovery traffic (mDNS, SSDP, DHCP, IGMP)
    that should not trigger false ML alarms on live Wi-Fi/Ethernet interfaces.
    Note: TCP packets from 0.0.0.0/255.255.255.255 are NEVER ignored (spoofing rule applies).
    """
    dst_ip = (flow.dest_first_ip or flow.key.endpoint_b or "").strip()
    proto = flow.key.protocol
    if not dst_ip:
        return False
    # IPv4 multicast 224.0.0.0/4 (mDNS 224.0.0.251, SSDP 239.255.255.250, IGMP)
    try:
        first_octet = int(dst_ip.split(".", 1)[0])
        if 224 <= first_octet <= 239:
            return True
    except (ValueError, IndexError):
        pass
    # UDP broadcast (DHCP, NetBIOS, LAN discovery) — never suppress TCP
    if proto == 17 and (dst_ip == "255.255.255.255" or dst_ip.endswith(".255")):
        return True
    return False


def _is_benign_outbound_web_browsing(
    flow: Flow,
    features: Mapping[str, float],
    *,
    rf_score: float,
) -> bool:
    """Suppress false ML-only alerts on normal outbound HTTPS/HTTP browsing flows.

    Physical Wi-Fi NICs with GRO/LRO coalesce incoming TLS frames into large segments,
    inflating ``packet_length_std`` (> 900 B) and occasionally causing XGBoost to spike on
    finished 3-way-handshake web flows even when Challenger RF classifies them as BENIGN
    and no deterministic rule fired.
    """
    if flow.key.protocol != 6:
        return False
    src_str = (flow.source_first_ip or "").strip()
    dst_str = (flow.dest_first_ip or "").strip()
    try:
        src_ip = ipaddress.ip_address(src_str)
        dst_ip = ipaddress.ip_address(dst_str)
    except ValueError:
        return False

    src_port = int(flow.source_first_port or 0)
    dst_port = int(flow.dest_first_port or 0)

    # Normal outbound client -> public web server, OR mid-stream observed public :443 -> client
    outbound_web = (
        dst_port in (80, 443, 8080, 8443)
        and src_port >= 1024
        and src_ip.is_private
        and not src_ip.is_loopback
        and dst_ip.is_global
        and flow.syn_count >= 1
    )
    midstream_tls = (
        src_port == 443
        and dst_port >= 1024
        and src_ip.is_global
        and dst_ip.is_private
        and not dst_ip.is_loopback
        and flow.ack_count >= 8
    )
    if not (outbound_web or midstream_tls):
        return False

    if flow.ack_count < 5 or flow.rst_count > 0:
        return False
    if float(features.get("flow_packets_per_s", 0.0)) >= 50.0:
        return False

    if rf_score < 0.50 or (float(features.get("packet_length_std", 0.0)) > 900.0 and rf_score < 0.65):
        return True
    return False


def _is_benign_gateway_discovery_probe(
    flow: Flow,
    rule_match: Any,
    trusted_gateway_ips: frozenset[str],
) -> bool:
    """Exempt routine low-port-count device-discovery probes from the local router/gateway."""
    if not trusted_gateway_ips or getattr(rule_match, "rule_id", "") != "RULE-PORT-SCAN-MULTI-FLOW":
        return False
    src_ip = (flow.source_first_ip or "").strip()
    if src_ip not in trusted_gateway_ips:
        return False
    matched_val = str(getattr(rule_match, "matched_value", ""))
    if "unique_ports=" in matched_val:
        try:
            count_part = matched_val.split("unique_ports=", 1)[1].split(",", 1)[0].strip()
            return int(count_part) <= 10
        except (ValueError, IndexError):
            return False
    return False


class LiveLabMonitor:
    """Safe observational-only network monitor."""

    def __init__(
        self,
        engine: ReplayEngine | None = None,
        inference_service: Any | None = None,
        alert_threshold: float = 0.50,
        on_alert_callback: Callable[[AlertEvent], None] | None = None,
        on_flow_callback: Callable[[FlowObservation], None] | None = None,
        max_observations: int = 10000,
        dedup_window_s: float = 5.0,
        rule_engine: RuleEngine | None = None,
        policy: Any | None = None,
        safety_gate: Any | None = None,
        state_builder: Any | None = None,
        benchmark: str = "cicids2017",
        idle_timeout_s: float | None = None,
        streaming_snapshots: bool = False,
        snapshot_interval_s: float = 1.0,
        snapshot_packet_stride: int = 20,
        min_packets_for_snapshot: int = 5,
        min_duration_ms_for_snapshot: float = 50.0,
        half_open_timeout_s: float | None = None,
        partial_alert_threshold: float = 0.75,
        partial_confirm_hits: int = 2,
        detection_engine: str = "hybrid",
        trusted_gateway_ips: Iterable[str] | None = None,
        use_live_context: bool = False,
        combine_live_context: bool = False,
    ) -> None:
        self.engine = engine
        self.inference_service = inference_service
        self.alert_threshold = alert_threshold
        self.on_alert_callback = on_alert_callback
        self.on_flow_callback = on_flow_callback
        self.max_observations = max_observations
        self.dedup_window_s = dedup_window_s
        self.rule_engine = rule_engine if rule_engine is not None else RuleEngine()
        self.policy = policy
        self.safety_gate = safety_gate
        self.state_builder = state_builder
        self.benchmark = benchmark
        self.idle_timeout_s = idle_timeout_s or (engine.idle_timeout_s if engine is not None else 120.0)
        self.streaming_snapshots = streaming_snapshots
        self.snapshot_interval_s = snapshot_interval_s
        self.snapshot_packet_stride = snapshot_packet_stride
        self.min_packets_for_snapshot = min_packets_for_snapshot
        self.min_duration_ms_for_snapshot = min_duration_ms_for_snapshot
        self.half_open_timeout_s = half_open_timeout_s
        self.partial_alert_threshold = max(alert_threshold, float(partial_alert_threshold))
        self.partial_confirm_hits = max(1, int(partial_confirm_hits))
        self.detection_engine = (
            detection_engine if detection_engine in ("hybrid", "ml_only", "rules_only") else "hybrid"
        )
        self.use_live_context: bool = bool(use_live_context) or (benchmark == "live_ctx_v1")
        self.combine_live_context: bool = bool(combine_live_context)
        self._live_ctx_extractor = LiveContextExtractor()
        self.trusted_gateway_ips: frozenset[str] = frozenset(
            str(ip).strip() for ip in (trusted_gateway_ips or ()) if str(ip).strip()
        )
        self.alerts: list[AlertEvent] = []
        self.observations: deque[FlowObservation] = deque(maxlen=max_observations)
        self._last_alert_time: dict[str, float] = {}
        self._partial_ml_hits: dict[Any, int] = {}
        self._alerted_conn_ids: dict[int, tuple[str | None, str | None, bool, str | None, list[float] | None, list[float] | None]] = {}
        self._running = False
        self._builder: FlowBuilder | None = None
        self._flow_idx: int = 0
        self._reset_epoch: int = 0

    def process_packet_stream(
        self,
        packet_generator: Generator[PacketInfo, None, None],
        ground_truth_resolver: Callable[[Flow], int | None] | None = None,
        mode: str = "live",
    ) -> list[AlertEvent]:
        """Ingest streaming packets in userland/test mode, evaluate flows, and emit alerts.

        Every completed flow (and in streaming mode, every live mid-flow snapshot) produces
        a FlowObservation; confirmed attack detections additionally produce an AlertEvent.
        """
        builder = FlowBuilder(
            idle_timeout_s=self.idle_timeout_s,
            streaming_snapshots=self.streaming_snapshots,
            snapshot_interval_s=self.snapshot_interval_s,
            snapshot_packet_stride=self.snapshot_packet_stride,
            min_packets_for_snapshot=self.min_packets_for_snapshot,
            min_duration_ms_for_snapshot=self.min_duration_ms_for_snapshot,
            half_open_timeout_s=self.half_open_timeout_s,
        )
        self._builder = builder
        self.alerts.clear()
        self._last_alert_time.clear()
        self._partial_ml_hits.clear()
        self._alerted_conn_ids.clear()
        self._flow_idx = 0

        for pkt in packet_generator:
            completed = builder.process_packet(pkt)
            for fl in completed:
                self._flow_idx += 1
                self._evaluate_and_alert(fl, self._flow_idx, mode=mode)

        for fl in builder.flush_all():
            self._flow_idx += 1
            self._evaluate_and_alert(fl, self._flow_idx, mode=mode)

        return list(self.alerts)

    def sweep_idle_flows(self, now: float | None = None, mode: str = "live") -> int:
        """Expire idle or half-open flows even during quiet traffic windows."""
        if self._builder is None:
            return 0
        expired = self._builder.check_timeouts(now if now is not None else time.time())
        for fl in expired:
            self._flow_idx += 1
            self._evaluate_and_alert(fl, self._flow_idx, mode=mode)
        return len(expired)

    def _supports_combined_live_context(self) -> bool:
        """Return True when Unified R10 and LIVE_CTX_V1 should both run and combine in backend."""
        if not self.combine_live_context or self.use_live_context or self.benchmark != "unified":
            return False
        svc = self.inference_service
        if svc is None or not hasattr(svc, "load_xgb") or not hasattr(svc, "repo_root"):
            return False
        return bool((svc.repo_root / "models" / "live_ctx_v1" / "xgboost_live_ctx_v1.json").exists())

    def flush_flows(self, mode: str = "live") -> list[FlowObservation]:
        """Flush any active flows from the builder and evaluate them immediately."""
        if self._builder is not None:
            flushed = self._builder.flush_all()
            for fl in flushed:
                self._flow_idx += 1
                self._evaluate_and_alert(fl, self._flow_idx, mode=mode)
        return list(self.observations)

    def reset_state(self) -> None:
        """Reset flow numbering, active flow builder state, correlators, and buffers."""
        self._reset_epoch += 1
        self._flow_idx = 0
        if self._builder is not None:
            self._builder.reset_state()
        self.observations.clear()
        self.alerts.clear()
        self._last_alert_time.clear()
        self._partial_ml_hits.clear()
        self._alerted_conn_ids.clear()
        if hasattr(self, "_live_ctx_extractor") and hasattr(self._live_ctx_extractor, "reset"):
            self._live_ctx_extractor.reset()
        if hasattr(self, "rule_engine") and hasattr(self.rule_engine, "reset_correlators"):
            self.rule_engine.reset_correlators()

    def _evaluate_and_alert(self, flow: Flow, flow_idx: int, mode: str = "live") -> None:
        """Run model inference, record the observation, and emit an alert when threshold is crossed."""
        eval_epoch = self._reset_epoch
        t_pipeline_start = time.perf_counter()
        t0_feat = time.perf_counter()
        use_combined = self._supports_combined_live_context()
        if use_combined:
            r10_features = flow.to_features()
            ctx_features = self._live_ctx_extractor.extract(flow)
            features = r10_features
        else:
            r10_features = None
            ctx_features = None
            features = self._live_ctx_extractor.extract(flow) if self.use_live_context else flow.to_features()
        t_features_ms = (time.perf_counter() - t0_feat) * 1000.0

        session_key = f"{flow.source_first_ip}->{flow.dest_first_ip}"
        rf_score = 0.0
        xgb_score: float | None = None
        lstm_score: float | None = None
        fusion_score: float | None = None
        r10_xgb_val: float | None = None
        live_ctx_xgb_val: float | None = None
        inf_source = "XGBOOST"

        eng_mode = self.detection_engine if self.detection_engine in ("hybrid", "ml_only", "rules_only") else "hybrid"
        use_ml = eng_mode in ("hybrid", "ml_only")
        use_rules = eng_mode in ("hybrid", "rules_only")
        obs_bench = "live_ctx_v1" if self.use_live_context else self.benchmark
        obs_contract = (
            "LIVE_CTX_V1"
            if self.use_live_context
            else ("R4" if "unsw" in str(self.benchmark).lower() else "R10")
        )
        obs_model_name: str | None = None

        t0_inf = time.perf_counter()
        if not use_ml:
            pred = 0
            conf = 0.0
            rf_score = None
            xgb_score = None
            inf_source = "RULE"
        elif self.inference_service is not None and hasattr(self.inference_service, "infer"):
            if use_combined and r10_features is not None and ctx_features is not None:
                r10_res = self.inference_service.infer(
                    features=r10_features,
                    session_key=session_key,
                    benchmark=self.benchmark,
                    threshold=self.alert_threshold,
                    primary_detector="xgboost",
                )
                ctx_res = self.inference_service.infer(
                    features=ctx_features,
                    session_key=session_key,
                    benchmark="live_ctx_v1",
                    threshold=self.alert_threshold,
                    primary_detector="xgboost",
                    contract="LIVE_CTX_V1",
                )
                r10_xgb_val = round(
                    float(r10_res.xgb_score) if r10_res.xgb_score is not None else float(r10_res.attack_score),
                    4,
                )
                live_ctx_xgb_val = round(
                    float(ctx_res.xgb_score) if ctx_res.xgb_score is not None else float(ctx_res.attack_score),
                    4,
                )
                proto = int(flow.key.protocol)
                src_port = int(flow.source_first_port or flow.key.port_a)
                dst_port = int(flow.dest_first_port or flow.key.port_b)
                src_ip = (flow.source_first_ip or flow.key.endpoint_a or "").strip()
                dst_ip = (flow.dest_first_ip or flow.key.endpoint_b or "").strip()
                is_loopback_ipc = src_ip.startswith("127.") and dst_ip.startswith("127.")
                is_trusted_gw = src_ip in self.trusted_gateway_ips
                port_scan_thresh = 15.0 if is_trusted_gw else 4.0
                is_discovery_udp = (
                    src_port in (53, 5353, 1900)
                    or dst_port in (53, 5353, 1900)
                    or dst_ip.startswith(("224.", "239."))
                    or dst_ip == "255.255.255.255"
                )
                same_target_tcp_5s = (
                    self._live_ctx_extractor.recent_same_target_tcp_connections(
                        src_ip, dst_ip, dst_port, float(getattr(flow, "last_time", 0.0) or 0.0), window_s=5.0
                    )
                    if (proto == 6 and not is_loopback_ipc and dst_port > 0)
                    else 0
                )
                has_ctx_signal = (not is_loopback_ipc) and (
                    float(ctx_features.get("src_unique_dst_ports_10s", 0.0)) >= port_scan_thresh
                    or float(ctx_features.get("src_syn_only_flows_5s", 0.0)) >= (10.0 if is_trusted_gw else 4.0)
                    or (proto == 6 and same_target_tcp_5s >= (20 if is_trusted_gw else 12))
                    or (
                        proto == 17
                        and not is_discovery_udp
                        and flow.packet_count >= 5
                        and float(ctx_features.get("src_udp_pkts_5s", 0.0)) >= 20.0
                    )
                    or (
                        proto == 1
                        and float(ctx_features.get("src_icmp_pkts_5s", 0.0)) >= 8.0
                        and float(r10_features.get("flow_packets_per_s", 0.0)) >= 4.5
                    )
                    or (proto == 6 and float(ctx_features.get("src_slow_tcp_sockets_15s", 0.0)) >= 3.0)
                    or (
                        proto == 6
                        and flow.syn_count >= 2
                        and flow.ack_count <= flow.syn_count
                        and float(r10_features.get("flow_packets_per_s", 0.0)) >= 100.0
                    )
                    or (
                        float(ctx_features.get("is_half_open", 0.0)) >= 1.0
                        and float(ctx_features.get("src_unique_dst_ports_10s", 0.0)) >= (12.0 if is_trusted_gw else 3.0)
                    )
                )
                if has_ctx_signal and (live_ctx_xgb_val >= r10_xgb_val or ctx_res.prediction == 1):
                    inf_res = ctx_res
                    features = ctx_features
                else:
                    inf_res = r10_res
                    features = r10_features
            elif self.use_live_context:
                inf_res = self.inference_service.infer(
                    features=features,
                    session_key=session_key,
                    benchmark="live_ctx_v1",
                    threshold=self.alert_threshold,
                    primary_detector="xgboost",
                    contract="LIVE_CTX_V1",
                )
            else:
                inf_res = self.inference_service.infer(
                    features=features,
                    session_key=session_key,
                    benchmark=self.benchmark,
                    threshold=self.alert_threshold,
                    primary_detector="xgboost",
                )
            pred = inf_res.prediction
            conf = float(inf_res.attack_score)
            rf_score = float(inf_res.rf_score) if inf_res.rf_score is not None else None
            xgb_score = float(inf_res.xgb_score) if inf_res.xgb_score is not None else conf
            # Mid-stream local loopback IPC (e.g. IDE/browser sockets with syn=0) is never an external attack
            src_ip_chk = (flow.source_first_ip or flow.key.endpoint_a or "").strip()
            dst_ip_chk = (flow.dest_first_ip or flow.key.endpoint_b or "").strip()
            if mode == "live" and src_ip_chk.startswith("127.") and dst_ip_chk.startswith("127.") and flow.syn_count == 0:
                pred = 0
                conf = min(conf, 0.05)
                xgb_score = min(xgb_score, 0.05)
            if r10_xgb_val is None and not (use_combined or self.use_live_context or obs_bench == "live_ctx_v1"):
                r10_xgb_val = round(xgb_score, 4)
            if live_ctx_xgb_val is None and (self.use_live_context or getattr(inf_res, "benchmark", "") == "live_ctx_v1"):
                live_ctx_xgb_val = round(xgb_score, 4)
            lstm_score = float(inf_res.lstm_score) if inf_res.lstm_score is not None else None
            fusion_score = float(inf_res.fusion_score) if inf_res.fusion_score is not None else None
            inf_source = "XGBOOST" if "XGB" in inf_res.inference_source else inf_res.inference_source
            obs_bench = getattr(inf_res, "benchmark", obs_bench) or obs_bench
            obs_contract = getattr(inf_res, "feature_contract", obs_contract) or obs_contract
            obs_model_name = (
                getattr(inf_res, "xgb_model_id", None)
                or ("xgboost_live_ctx_v1.json" if obs_bench == "live_ctx_v1" else f"xgboost_{obs_bench}.json")
            )
        elif self.engine is not None:
            pred, conf = self.engine.predict_features(features)
            rf_score = conf
            xgb_score = conf
            inf_source = "RF"
            obs_model_name = getattr(self.engine, "model_id", None) or f"rf_{obs_bench}"
        else:
            raise RuntimeError("Neither inference_service nor engine is configured on LiveLabMonitor")
        t_infer_ms = (time.perf_counter() - t0_inf) * 1000.0

        proto = "TCP" if flow.key.protocol == 6 else ("UDP" if flow.key.protocol == 17 else f"PROTO_{flow.key.protocol}")

        # Deterministic rule checks (independent of ML model; skipped in ml_only mode)
        t0_rules = time.perf_counter()
        if use_rules:
            raw_rule_matches = self.rule_engine.evaluate_flow(flow)
            if mode == "live" and self.trusted_gateway_ips:
                rule_matches = [
                    r for r in raw_rule_matches
                    if not _is_benign_gateway_discovery_probe(flow, r, self.trusted_gateway_ips)
                ]
            else:
                rule_matches = raw_rule_matches
            rule_ids = [r.rule_id for r in rule_matches]
            rule_alert = len(rule_matches) > 0
        else:
            rule_matches = []
            rule_ids = []
            rule_alert = False
        raw_model_alert = bool(use_ml and pred == 1 and conf >= self.alert_threshold)
        t_rules_ms = (time.perf_counter() - t0_rules) * 1000.0

        # Flow lifecycle stage & 3-layer Anti-False-Alarm Confirmation Gate for mid-flow snapshots
        is_partial = bool(getattr(flow, "is_partial", False))
        fast_path = bool(getattr(flow, "fast_path_triggered", False))
        snap_seq = int(getattr(flow, "snapshot_seq", 0))
        flow_stage = "FAST_PATH" if fast_path else ("MID_FLOW" if is_partial else "COMPLETED")

        # Suppress false ML alarms on background LAN multicast/broadcast discovery noise
        # and normal outbound HTTPS/HTTP web browsing in live mode.
        suppressed_live_benign = False
        if mode == "live" and not rule_alert and (
            _is_benign_lan_multicast_noise(flow)
            or _is_benign_outbound_web_browsing(flow, features, rf_score=float(rf_score or 0.0))
        ):
            raw_model_alert = False
            pred = 0
            suppressed_live_benign = True

        if is_partial:
            if rule_alert:
                # Deterministic RFC/volumetric/port-scan rules have 0% FP and confirm immediately
                model_alert = raw_model_alert
                is_alert = True
                confirmation_state = "CONFIRMED"
            elif raw_model_alert:
                # Mid-flow ML-only anti-false-alarm gate:
                # Require stricter threshold OR dual-detector agreement AND consecutive hysteresis hits
                # (except unanimous high-confidence Champion + Challenger consensus).
                unanimous_high = bool(
                    conf >= 0.92
                    and (rf_score is None or float(rf_score) >= 0.65)
                )
                strong_partial = bool(
                    conf >= self.partial_alert_threshold
                    or (conf >= self.alert_threshold and float(rf_score or 0.0) >= self.alert_threshold)
                )
                if strong_partial:
                    hits = self._partial_ml_hits.get(flow.key, 0) + 1
                    self._partial_ml_hits[flow.key] = hits
                    if unanimous_high or hits >= self.partial_confirm_hits:
                        model_alert = True
                        is_alert = True
                        confirmation_state = "CONFIRMED"
                    else:
                        # Single transient micro-window spike: log for visibility, suppress false alarm
                        model_alert = False
                        is_alert = False
                        pred = 0
                        confirmation_state = "MONITORING_HYSTERESIS"
                else:
                    self._partial_ml_hits.pop(flow.key, None)
                    model_alert = False
                    is_alert = False
                    pred = 0
                    confirmation_state = "BENIGN"
            else:
                self._partial_ml_hits.pop(flow.key, None)
                model_alert = False
                is_alert = False
                confirmation_state = "BENIGN"
        else:
            # Completed flow: clean up partial tracker and apply unchanged frozen decision boundary
            self._partial_ml_hits.pop(flow.key, None)
            model_alert = raw_model_alert
            is_alert = model_alert or rule_alert
            confirmation_state = "CONFIRMED" if is_alert else "BENIGN"

        if model_alert and rule_alert:
            detection_source = "HYBRID"
        elif rule_alert:
            detection_source = "RULE"
        elif model_alert:
            detection_source = inf_source
        else:
            detection_source = "NONE"

        # Hybrid threat score reconciling ML posterior and rule engine severity
        threat_score = 0.0 if suppressed_live_benign else conf
        if rule_alert:
            has_high = any(getattr(r, "severity", "") == "HIGH" for r in rule_matches)
            rule_floor = 0.85 if has_high else 0.65
            threat_score = max(conf, rule_floor)

        # Advisory DQN response policy and deterministic safety gate evaluation.
        # For benign/unconfirmed mid-flow snapshots, keep ALLOW without advancing safety-gate cooldowns.
        dqn_action_str: str | None = None
        enforced_action_str: str | None = None
        override_applied = False
        override_reason: str | None = None
        causal_state_list: list[float] | None = None
        dqn_q_list: list[float] | None = None

        t0_resp = time.perf_counter()
        conn_id = int(getattr(flow, "connection_id", 0) or 0)
        already_alerted_state = self._alerted_conn_ids.get(conn_id) if (conn_id > 0 and is_alert) else None
        should_eval_response = (not is_partial) or is_alert
        if already_alerted_state is not None:
            (
                dqn_action_str,
                enforced_action_str,
                override_applied,
                override_reason,
                causal_state_list,
                dqn_q_list,
            ) = already_alerted_state
        elif should_eval_response and self.state_builder is not None and self.policy is not None and self.safety_gate is not None:
            try:
                import torch
                from xrlids.response.types import Action
                bytes_per_s = features.get("flow_bytes_per_s", 0.0)
                state_vec = self.state_builder.build_state(attack_score=threat_score, flow_bytes_per_s=bytes_per_s)
                causal_state_list = [round(float(x), 4) for x in state_vec]
                with torch.no_grad():
                    q_vals = self.policy(torch.from_numpy(state_vec).float().unsqueeze(0))
                    dqn_q_list = [round(float(x), 3) for x in q_vals[0].tolist()]
                    proposed_idx = int(torch.argmax(q_vals, dim=-1).item())
                    proposed_action = Action(proposed_idx)
                dqn_action_str = proposed_action.name

                enforced_action, override_applied, override_reason = self.safety_gate.enforce_safety(
                    step=flow_idx,
                    flow_id=f"live_{flow_idx}",
                    host_id=flow.source_first_ip,
                    proposed_action=proposed_action,
                )
                enforced_action_str = enforced_action.name
                rem_cool = self.safety_gate.get_remaining_cooldown(flow.source_first_ip, flow_idx)
                self.state_builder.update_history(
                    attack_score=threat_score,
                    enforced_action=enforced_action,
                    cooldown_remaining=rem_cool,
                )
                if conn_id > 0 and is_alert:
                    self._alerted_conn_ids[conn_id] = (
                        dqn_action_str,
                        enforced_action_str,
                        override_applied,
                        override_reason,
                        causal_state_list,
                        dqn_q_list,
                    )
            except Exception as exc:
                logger.debug("Policy/safety gate evaluation bypassed for flow %d: %s", flow_idx, exc)
        elif is_partial and self.policy is not None:
            dqn_action_str = "ALLOW"
            enforced_action_str = "ALLOW"
            if self.state_builder is not None:
                try:
                    sv = self.state_builder.build_state(attack_score=threat_score, flow_bytes_per_s=features.get("flow_bytes_per_s", 0.0))
                    causal_state_list = [round(float(x), 4) for x in sv]
                except Exception:
                    pass
        t_resp_ms = (time.perf_counter() - t0_resp) * 1000.0
        t_total_ms = (time.perf_counter() - t_pipeline_start) * 1000.0

        latencies = {
            "features_ms": round(t_features_ms, 3),
            "inference_ms": round(t_infer_ms, 3),
            "rules_ms": round(t_rules_ms, 3),
            "response_ms": round(t_resp_ms, 3),
            "total_ms": round(t_total_ms, 3),
        }

        is_simulated = mode in ("sample", "isolated_lab", "dataset")
        cap_iface = getattr(flow, "capture_iface", "") or ""
        provenance = classify_capture_provenance(
            mode=mode,
            capture_iface=cap_iface,
            src_ip=flow.source_first_ip,
            dst_ip=flow.dest_first_ip,
            is_simulated=is_simulated,
        )

        rule_detail_list = [
            {
                "rule_id": getattr(r, "rule_id", ""),
                "name": getattr(r, "name", ""),
                "severity": getattr(r, "severity", ""),
                "description": getattr(r, "description", ""),
                "matched_value": getattr(r, "matched_value", ""),
            }
            for r in rule_matches
        ]

        observation = FlowObservation(
            timestamp=datetime.now(timezone.utc).isoformat(),
            flow_id=flow_idx,
            src_endpoint=f"{flow.source_first_ip}:{flow.source_first_port}",
            dst_endpoint=f"{flow.dest_first_ip}:{flow.dest_first_port}",
            protocol=proto,
            packet_count=flow.packet_count,
            duration_ms=round(flow.duration_ms, 2),
            attack_score=round(conf, 4),
            prediction_class=pred,
            prediction_label="ATTACK" if pred == 1 else "BENIGN",
            is_alert=is_alert,
            ground_truth="UNKNOWN",
            features=features,
            mode=mode,
            is_simulated=is_simulated,
            rule_triggered=rule_alert,
            rule_matches=rule_ids,
            detection_source=detection_source,
            xgb_score=round(xgb_score, 4) if xgb_score is not None else None,
            rf_score=round(rf_score, 4) if rf_score is not None else None,
            lstm_score=round(lstm_score, 4) if lstm_score is not None else None,
            fusion_score=round(fusion_score, 4) if fusion_score is not None else None,
            dqn_action=dqn_action_str,
            enforced_action=enforced_action_str,
            safety_override=override_applied,
            override_reason=override_reason,
            stage_latencies_ms=latencies,
            is_partial=is_partial,
            flow_stage=flow_stage,
            snapshot_seq=snap_seq,
            confirmation_state=confirmation_state,
            causal_state=causal_state_list,
            dqn_q_values=dqn_q_list,
            hybrid_threat_score=round(threat_score, 4),
            source_ip=flow.source_first_ip,
            capture_iface=cap_iface,
            capture_provenance=provenance,
            detection_engine=eng_mode,
            benchmark=obs_bench,
            feature_contract=obs_contract,
            model_name=obs_model_name,
            r10_xgb_score=r10_xgb_val,
            live_ctx_xgb_score=live_ctx_xgb_val,
            connection_id=conn_id,
            rule_details=rule_detail_list,
        )
        if eval_epoch != self._reset_epoch:
            return
        self.observations.append(observation)
        if self.on_flow_callback is not None:
            self.on_flow_callback(observation)

        if is_alert:
            has_high_rule = any(r.severity == "HIGH" for r in rule_matches)
            if conf >= 0.85 or has_high_rule:
                level = "HIGH"
            elif conf >= 0.65 or any(r.severity == "MEDIUM" for r in rule_matches):
                level = "MEDIUM"
            else:
                level = "LOW"

            alert_key = f"{observation.src_endpoint}->{observation.dst_endpoint}:{proto}"
            now_mono = time.monotonic()
            is_dedup = already_alerted_state is not None
            if alert_key in self._last_alert_time:
                if (now_mono - self._last_alert_time[alert_key]) < self.dedup_window_s:
                    is_dedup = True

            if not is_dedup:
                self._last_alert_time[alert_key] = now_mono

            alert = AlertEvent(
                timestamp=observation.timestamp,
                flow_id=flow_idx,
                alert_level=level,
                confidence=round(conf, 4),
                src_endpoint=observation.src_endpoint,
                dst_endpoint=observation.dst_endpoint,
                protocol=proto,
                packet_count=flow.packet_count,
                duration_ms=round(flow.duration_ms, 2),
                details={k: round(v, 4) for k, v in features.items()},
                mode=mode,
                deduplicated=is_dedup,
                rule_triggered=rule_alert,
                rule_matches=rule_ids,
                detection_source=detection_source,
                xgb_score=round(xgb_score, 4) if xgb_score is not None else None,
                rf_score=round(rf_score, 4) if rf_score is not None else None,
                lstm_score=round(lstm_score, 4) if lstm_score is not None else None,
                fusion_score=round(fusion_score, 4) if fusion_score is not None else None,
                dqn_action=dqn_action_str,
                enforced_action=enforced_action_str,
                safety_override=override_applied,
                override_reason=override_reason,
                stage_latencies_ms=latencies,
                is_partial=is_partial,
                flow_stage=flow_stage,
                snapshot_seq=snap_seq,
                confirmation_state=confirmation_state,
                causal_state=causal_state_list,
                dqn_q_values=dqn_q_list,
                hybrid_threat_score=round(threat_score, 4),
                source_ip=flow.source_first_ip,
                capture_iface=cap_iface,
                capture_provenance=provenance,
                detection_engine=eng_mode,
                benchmark=obs_bench,
                feature_contract=obs_contract,
                model_name=obs_model_name,
                connection_id=conn_id,
                rule_details=rule_detail_list,
            )
            self.alerts.append(alert)
            if self.on_alert_callback is not None:
                self.on_alert_callback(alert)

    @classmethod
    def check_raw_socket_capability(cls) -> bool:
        """Check whether the current execution context has permissions for raw sockets."""
        try:
            # Attempt to create raw AF_PACKET socket (requires CAP_NET_RAW / root on Linux)
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            s.close()
            return True
        except (PermissionError, OSError, AttributeError):
            return False
