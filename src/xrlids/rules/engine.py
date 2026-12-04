"""Deterministic security rule engine for fast, policy-based network intrusion detection.

Provides deterministic detection of known attacks and policy violations
independently of machine-learning models. Rules are explicit, deterministic,
testable, and have zero dependencies on model weights or heuristics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import time
from typing import TYPE_CHECKING, Any, Callable, Sequence

from xrlids.rules.correlation import (
    DDoSCorrelationResult,
    MultiFlowDDoSCorrelator,
    MultiFlowPortScanCorrelator,
    MultiFlowSlowHttpCorrelator,
    PortScanCorrelationResult,
    SlowHttpCorrelationResult,
)

if TYPE_CHECKING:
    from xrlids.demo.flow import Flow


@dataclass(frozen=True)
class RuleMatch:
    """Represents a single deterministic rule match."""

    rule_id: str
    name: str
    severity: str  # "HIGH", "MEDIUM", "LOW"
    description: str
    matched_value: str


@dataclass
class SecurityRule:
    """Specification of a deterministic detection rule."""

    rule_id: str
    name: str
    severity: str
    description: str
    evaluator: Callable[[Flow], RuleMatch | None]

    def evaluate(self, flow: Flow) -> RuleMatch | None:
        """Evaluate rule against a Flow instance."""
        return self.evaluator(flow)


def _eval_tcp_invalid_flags(flow: Flow) -> RuleMatch | None:
    """RULE-TCP-INVALID-FLAGS: Check for illegal TCP control flag combinations (RFC 793/1122)."""
    if flow.key.protocol != 6:
        return None

    if getattr(flow, "has_syn_fin", False):
        return RuleMatch(
            rule_id="RULE-TCP-INVALID-FLAGS",
            name="TCP Invalid Flags (SYN+FIN)",
            severity="HIGH",
            description="RFC 793 violation: simultaneous SYN and FIN flags set (stealth/fingerprint probe).",
            matched_value="SYN+FIN",
        )
    if getattr(flow, "has_syn_rst", False):
        return RuleMatch(
            rule_id="RULE-TCP-INVALID-FLAGS",
            name="TCP Invalid Flags (SYN+RST)",
            severity="HIGH",
            description="Invalid TCP state: simultaneous SYN and RST flags set.",
            matched_value="SYN+RST",
        )
    if getattr(flow, "has_xmas_flags", False):
        return RuleMatch(
            rule_id="RULE-TCP-INVALID-FLAGS",
            name="TCP Xmas Scan Flags",
            severity="HIGH",
            description="Stealth scan signature: Xmas scan (FIN, PSH, and URG flags all set).",
            matched_value="FIN+PSH+URG",
        )
    if getattr(flow, "has_null_flags", False):
        return RuleMatch(
            rule_id="RULE-TCP-INVALID-FLAGS",
            name="TCP NULL Scan Flags",
            severity="HIGH",
            description="Stealth scan signature: NULL scan (zero control flags in TCP packet).",
            matched_value="NULL (flags=0)",
        )
    if getattr(flow, "invalid_flags_count", 0) > 0:
        return RuleMatch(
            rule_id="RULE-TCP-INVALID-FLAGS",
            name="TCP Invalid Flag Anomaly",
            severity="HIGH",
            description=f"Illegal TCP flag combination encountered ({flow.invalid_flags_count} packet(s)).",
            matched_value=f"invalid_flags_count={flow.invalid_flags_count}",
        )
    return None


def _eval_syn_flood(flow: Flow) -> RuleMatch | None:
    """RULE-SYN-FLOOD: Check for unanswered or extreme SYN flood patterns."""
    if flow.key.protocol != 6:
        return None

    syn = flow.syn_count
    ack = flow.ack_count

    # High SYN count with zero ACK response
    if syn >= 20 and ack == 0:
        return RuleMatch(
            rule_id="RULE-SYN-FLOOD",
            name="TCP SYN Flood (Zero ACK)",
            severity="HIGH",
            description=f"Unidirectional SYN flood: {syn} SYN packet(s) with 0 ACK response.",
            matched_value=f"syn_count={syn}, ack_count={ack}",
        )

    # Disproportionate SYN-to-ACK ratio with substantial volume
    if syn >= 10:
        ratio = syn / max(ack, 1.0)
        if ratio >= 10.0:
            return RuleMatch(
                rule_id="RULE-SYN-FLOOD",
                name="TCP SYN Flood (High SYN/ACK Ratio)",
                severity="HIGH",
                description=f"Disproportionate SYN-to-ACK ratio: {syn} SYNs to {ack} ACKs (ratio={ratio:.1f}).",
                matched_value=f"syn_count={syn}, ack_count={ack}, ratio={ratio:.2f}",
            )

    return None


def _eval_port_scan_single_flow(flow: Flow) -> RuleMatch | None:
    """RULE-PORT-SCAN: Check for single-flow rapid probe signatures."""
    if flow.key.protocol != 6:
        return None

    syn = flow.syn_count
    ack = flow.ack_count
    total_bytes = flow.total_bytes

    # Repeated probe packets with minimal/zero payload
    if syn >= 5 and total_bytes <= 250:
        return RuleMatch(
            rule_id="RULE-PORT-SCAN",
            name="TCP Single-Flow Port Probe",
            severity="MEDIUM",
            description=f"Rapid port probe signature: {syn} SYNs with only {total_bytes} total bytes.",
            matched_value=f"syn_count={syn}, total_bytes={total_bytes}",
        )

    if syn >= 3 and ack == 0 and total_bytes <= 180:
        return RuleMatch(
            rule_id="RULE-PORT-SCAN",
            name="TCP Unanswered Port Probe",
            severity="MEDIUM",
            description=f"Unanswered probe signature: {syn} SYNs, 0 ACKs, {total_bytes} total bytes.",
            matched_value=f"syn_count={syn}, ack_count=0, total_bytes={total_bytes}",
        )

    return None


def _eval_high_rate_burst(flow: Flow) -> RuleMatch | None:
    """RULE-HIGH-RATE-BURST: Check for extreme volumetric packet or byte bursts."""
    if flow.packet_count < 10:
        return None

    dur_s = max(flow.duration_s, 1e-6)
    pps = flow.packet_count / dur_s
    bps = flow.total_bytes / dur_s

    if pps >= 50000.0:
        return RuleMatch(
            rule_id="RULE-HIGH-RATE-BURST",
            name="High Volumetric Packet Rate Burst",
            severity="HIGH",
            description=f"Extreme packet rate burst: {pps:.1f} pkts/s (threshold: 50,000 pkts/s).",
            matched_value=f"flow_packets_per_s={pps:.1f}",
        )

    if bps >= 50000000.0:  # 50 MB/s per single flow
        return RuleMatch(
            rule_id="RULE-HIGH-RATE-BURST",
            name="High Volumetric Byte Rate Burst",
            severity="HIGH",
            description=f"Extreme byte rate burst: {bps / 1e6:.1f} MB/s (threshold: 50 MB/s).",
            matched_value=f"flow_bytes_per_s={bps:.1f}",
        )

    return None


def _eval_ip_spoof_reserved(flow: Flow) -> RuleMatch | None:
    """RULE-IP-SPOOF-RESERVED: Check for illegal or reserved source IP addresses.
    
    RFC 1122 / RFC 6890:
    - 0.0.0.0 or 255.255.255.255 initiating TCP connections.
    - Loopback address (127.0.0.0/8) transmitted externally across non-loopback destinations.
    - Note: Private addresses (RFC 1918 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are standard
      LAN addresses and are NOT classified as spoofed.
    """
    src_ip = flow.source_first_ip.strip()
    dst_ip = flow.dest_first_ip.strip()

    if not src_ip:
        return None

    if src_ip in ("0.0.0.0", "255.255.255.255") and flow.key.protocol == 6:
        return RuleMatch(
            rule_id="RULE-IP-SPOOF-RESERVED",
            name="Reserved/Broadcast Source IP on TCP",
            severity="HIGH",
            description=f"Illegal source IP {src_ip} initiating TCP connection (RFC 1122).",
            matched_value=f"src_ip={src_ip}",
        )

    # Loopback address emitted toward external non-loopback destination
    if src_ip.startswith("127.") and not dst_ip.startswith("127."):
        return RuleMatch(
            rule_id="RULE-IP-SPOOF-RESERVED",
            name="Cross-Interface Loopback Spoofing",
            severity="HIGH",
            description=f"Spoofed loopback source IP {src_ip} directed to external destination {dst_ip}.",
            matched_value=f"src_ip={src_ip}, dst_ip={dst_ip}",
        )

    return None


def _eval_icmp_flood(flow: Flow) -> RuleMatch | None:
    """RULE-ICMP-FLOOD: Check for genuine high-rate ICMP echo flood bursts.

    Requires elevated packet rate so slow normal background pings (0.5-1 pkt/s)
    never cause false-positive alerts.
    """
    if flow.key.protocol != 1:
        return None

    dur_s = max(flow.duration_s, 1e-6)
    pps = flow.packet_count / dur_s

    if flow.packet_count >= 20 and pps >= 5.0:
        return RuleMatch(
            rule_id="RULE-ICMP-FLOOD",
            name="ICMP Burst / Flood",
            severity="MEDIUM",
            description=f"High-volume ICMP traffic flood: {flow.packet_count} packets at {pps:.1f} pkts/s.",
            matched_value=f"packet_count={flow.packet_count}, flow_packets_per_s={pps:.1f}, protocol=ICMP",
        )

    if flow.packet_count >= 10 and pps >= 20.0:
        return RuleMatch(
            rule_id="RULE-ICMP-FLOOD",
            name="ICMP High-Rate Echo Burst",
            severity="MEDIUM",
            description=f"High-rate ICMP echo burst: {pps:.1f} pkts/s (threshold: 20 pkts/s).",
            matched_value=f"flow_packets_per_s={pps:.1f}, protocol=ICMP",
        )

    return None


class RuleEngine:
    """Deterministic, policy-based detection engine executing deterministic network rules."""

    # Explicit mapping of rules to their required feature keys
    RULE_REQUIRED_FEATURES: dict[str, tuple[str, ...]] = {
        "RULE-SYN-FLOOD": ("syn_count", "ack_count"),
        "RULE-PORT-SCAN": ("syn_count", "packet_length_mean"),
        "RULE-HIGH-RATE-BURST": ("flow_packets_per_s", "flow_bytes_per_s"),
        "RULE-PORT-SCAN-MULTI-FLOW": ("src_ip", "dst_ip", "dst_port"),
        "RULE-DDOS-FLOOD": ("src_ip", "dst_ip", "dst_port"),
        "RULE-IP-SPOOF-RESERVED": ("src_ip", "dst_ip"),
        "RULE-TCP-INVALID-FLAGS": ("packet_tcp_flags",),
        "RULE-ICMP-FLOOD": ("protocol", "packet_count"),
        "RULE-SLOW-HTTP-DOS": (
            "flow_duration_ms",
            "flow_packets_per_s",
            "flow_bytes_per_s",
            "packet_length_mean",
            "syn_count",
            "ack_count",
            "src_ip",
            "dst_ip",
            "dst_port",
        ),
    }

    def __init__(
        self,
        rules: Sequence[SecurityRule] | None = None,
        port_scan_correlator: MultiFlowPortScanCorrelator | None = None,
        ddos_correlator: MultiFlowDDoSCorrelator | None = None,
        slow_http_correlator: MultiFlowSlowHttpCorrelator | None = None,
    ) -> None:
        self.port_scan_correlator = port_scan_correlator or MultiFlowPortScanCorrelator()
        self.ddos_correlator = ddos_correlator or MultiFlowDDoSCorrelator()
        self.slow_http_correlator = slow_http_correlator or MultiFlowSlowHttpCorrelator()
        if rules is None:
            self.rules = self.get_default_rules()
        else:
            self.rules = list(rules)
        self.last_unavailable_features: list[str] = []
        self.last_unavailable_rules: list[str] = []

    def reset_correlators(self) -> None:
        """Reset stateful cross-flow port scan, DDoS, and slow-HTTP correlators."""
        self.port_scan_correlator.reset()
        self.ddos_correlator.reset()
        self.slow_http_correlator.reset()

    def get_default_rules(self) -> list[SecurityRule]:
        """Return the standard suite of deterministic security rules."""
        return [
            SecurityRule(
                rule_id="RULE-TCP-INVALID-FLAGS",
                name="TCP Invalid Control Flags",
                severity="HIGH",
                description="Checks for RFC 793/1122 violations and stealth scan flags (SYN+FIN, SYN+RST, Xmas, NULL).",
                evaluator=_eval_tcp_invalid_flags,
            ),
            SecurityRule(
                rule_id="RULE-SYN-FLOOD",
                name="TCP SYN Flood Detection",
                severity="HIGH",
                description="Checks for unidirectional SYN bursts or extreme SYN/ACK asymmetry.",
                evaluator=_eval_syn_flood,
            ),
            SecurityRule(
                rule_id="RULE-PORT-SCAN",
                name="Single-Flow Port Scan Probe",
                severity="MEDIUM",
                description="Checks for single-flow probe signatures characterized by low byte count and repeated SYNs.",
                evaluator=_eval_port_scan_single_flow,
            ),
            SecurityRule(
                rule_id="RULE-PORT-SCAN-MULTI-FLOW",
                name="Multi-Flow Port Scan Correlation",
                severity="HIGH",
                description="Tracks cross-flow activity to detect horizontal and vertical port scanning across distinct ports.",
                evaluator=lambda flow: self._eval_port_scan_multi_flow(flow),
            ),
            SecurityRule(
                rule_id="RULE-DDOS-FLOOD",
                name="Multi-Flow DDoS / Flood Correlation",
                severity="HIGH",
                description="Tracks sliding-window cross-flow SYN floods, rapid connection floods, and volumetric UDP floods per source->target pair.",
                evaluator=lambda flow: self._eval_ddos_multi_flow(flow),
            ),
            SecurityRule(
                rule_id="RULE-HIGH-RATE-BURST",
                name="Volumetric High-Rate Burst",
                severity="HIGH",
                description="Checks for volumetric bursts exceeding 50,000 pkts/s or 50 MB/s.",
                evaluator=_eval_high_rate_burst,
            ),
            SecurityRule(
                rule_id="RULE-IP-SPOOF-RESERVED",
                name="Reserved / Spoofed Source IP",
                severity="HIGH",
                description="Checks for invalid source addresses including 0.0.0.0 on TCP or cross-interface loopback.",
                evaluator=_eval_ip_spoof_reserved,
            ),
            SecurityRule(
                rule_id="RULE-ICMP-FLOOD",
                name="ICMP Echo Burst / Flood",
                severity="MEDIUM",
                description="Checks for volumetric ICMP echo floods exceeding 20 packets or 20 pkts/s.",
                evaluator=_eval_icmp_flood,
            ),
            SecurityRule(
                rule_id="RULE-SLOW-HTTP-DOS",
                name="Slow HTTP DoS / Held-Session Exhaustion",
                severity="HIGH",
                description="Tracks sliding-window multi-socket slow low-rate TCP/HTTP held connections targeting the same endpoint.",
                evaluator=lambda flow: self._eval_slow_http_dos(flow),
            ),
        ]

    def _eval_port_scan_multi_flow(self, flow: Flow) -> RuleMatch | None:
        """Internal evaluator executing multi-flow port scan correlation on flow observations.

        For active mid-flow streaming snapshots, avoids double-counting repeated checkpoints
        of the same ongoing flow (only snapshot_seq <= 1 or closed flows record a probe).
        Rejects ACK-only trailing server response/teardown packets with zero SYNs.
        """
        if flow.key.protocol != 6:
            return None
        if getattr(flow, "is_partial", False) and getattr(flow, "snapshot_seq", 0) > 1:
            return None
        # Only TCP connection-initiation probes (SYN or stealth scan invalid flags) count as probes.
        # Reverse server close/ACK teardown packets (syn_count=0, ack_count>=1) must never be counted.
        has_scan_init = (flow.syn_count > 0) or (getattr(flow, "invalid_flags_count", 0) > 0)
        if not has_scan_init:
            return None
        # Established multi-packet TCP data sessions with clean ACK traffic (no RST)
        # are normal client/server connections, not port-scan probes.
        if flow.ack_count >= 4 and flow.total_bytes > 500 and flow.rst_count == 0:
            return None

        src_ip = flow.source_first_ip or flow.key.endpoint_a
        dst_ip = flow.dest_first_ip or flow.key.endpoint_b
        dst_port = flow.dest_first_port or flow.key.port_b
        ts = getattr(flow, "last_time", getattr(flow, "end_time", getattr(flow, "start_time", time.monotonic())))

        corr_res = self.port_scan_correlator.record_probe(
            source_ip=src_ip,
            dest_ip=dst_ip,
            dest_port=dst_port,
            timestamp=ts,
            is_syn=has_scan_init,
            is_ack=flow.ack_count > 0,
        )
        if corr_res and corr_res.is_port_scan:
            return RuleMatch(
                rule_id=corr_res.rule_id,
                name="Multi-Flow Port Scan Correlation",
                severity=corr_res.severity,
                description=corr_res.description,
                matched_value=f"unique_ports={corr_res.unique_ports_count}, target={corr_res.target_ip}",
            )
        return None

    def _eval_slow_http_dos(self, flow: Flow) -> RuleMatch | None:
        """Evaluate sliding-window multi-socket Slow HTTP DoS / connection exhaustion."""
        if flow.key.protocol != 6:
            return None
        if flow.syn_count < 1 or flow.ack_count < 2 or flow.rst_count > 0:
            return None
        dur_ms = float(getattr(flow, "duration_ms", 0.0))
        pkt_count = int(getattr(flow, "packet_count", 0))
        if dur_ms < 4500.0 or pkt_count <= 0 or pkt_count > 15:
            return None

        dur_s = max(dur_ms / 1000.0, 1e-6)
        pps = pkt_count / dur_s
        bps = float(getattr(flow, "total_bytes", 0)) / dur_s
        mean_len = float(getattr(flow, "total_bytes", 0)) / max(pkt_count, 1)
        if pps > 3.0 or bps > 500.0 or mean_len > 350.0:
            return None

        src_ip = flow.source_first_ip or flow.key.endpoint_a
        dst_ip = flow.dest_first_ip or flow.key.endpoint_b
        src_port = int(flow.source_first_port or flow.key.port_a)
        dst_port = int(flow.dest_first_port or flow.key.port_b)
        # Exempt local loopback IPC on ephemeral server ports (>= 32768) such as IDE/LSP bridges
        if src_ip.startswith("127.") and dst_ip.startswith("127.") and dst_port >= 32768:
            return None
        ts = getattr(flow, "last_time", getattr(flow, "end_time", getattr(flow, "start_time", time.monotonic())))

        corr_res = self.slow_http_correlator.record_slow_flow(
            source_ip=src_ip,
            dest_ip=dst_ip,
            source_port=src_port,
            dest_port=dst_port,
            timestamp=ts,
        )
        if corr_res and corr_res.is_slow_http:
            return RuleMatch(
                rule_id=corr_res.rule_id,
                name="Slow HTTP DoS / Held-Session Exhaustion",
                severity=corr_res.severity,
                description=corr_res.description,
                matched_value=(
                    f"distinct_sockets={corr_res.distinct_sockets}, "
                    f"target={corr_res.target_ip}:{corr_res.target_port}, duration_ms={dur_ms:.1f}"
                ),
            )
        return None

    def _eval_ddos_multi_flow(self, flow: Flow) -> RuleMatch | None:
        """Evaluate sliding-window multi-flow DDoS/SYN/UDP flood correlation."""
        src_ip = flow.source_first_ip or flow.key.endpoint_a
        dst_ip = flow.dest_first_ip or flow.key.endpoint_b
        src_port = flow.source_first_port or flow.key.port_a
        dst_port = flow.dest_first_port or flow.key.port_b
        ts = getattr(flow, "last_time", getattr(flow, "end_time", getattr(flow, "start_time", time.monotonic())))

        corr_res = self.ddos_correlator.record_flow(
            source_ip=src_ip,
            dest_ip=dst_ip,
            source_port=src_port,
            dest_port=dst_port,
            protocol=flow.key.protocol,
            syn_count=flow.syn_count,
            ack_count=flow.ack_count,
            packet_count=flow.packet_count,
            timestamp=ts,
        )
        if corr_res and corr_res.is_ddos:
            return RuleMatch(
                rule_id=corr_res.rule_id,
                name=f"DDoS Flood ({corr_res.attack_type})",
                severity=corr_res.severity,
                description=corr_res.description,
                matched_value=f"flows_5s={corr_res.flows_in_window}, pkts_5s={corr_res.packets_in_window}, target={corr_res.target_ip}:{corr_res.target_port}",
            )
        return None

    def evaluate_flow(self, flow: Flow) -> list[RuleMatch]:
        """Evaluate all registered rules against a completed Flow object."""
        matches: list[RuleMatch] = []
        for rule in self.rules:
            match = rule.evaluate(flow)
            if match is not None:
                matches.append(match)
        return matches

    def evaluate_features_detailed(
        self,
        features: dict[str, float],
        endpoints: dict[str, Any] | None = None,
    ) -> tuple[list[RuleMatch], list[str], list[str]]:
        """Evaluate deterministic rules against a feature dictionary, explicitly recording missing features.

        Returns
        -------
        tuple[list[RuleMatch], list[str], list[str]]
            (matched_rules, unavailable_features, unavailable_rules)
        """
        matches: list[RuleMatch] = []
        unavail_features: set[str] = set()
        unavail_rules: set[str] = set()

        # 1. Check RULE-SYN-FLOOD requirements
        if "syn_count" not in features or "ack_count" not in features:
            unavail_rules.add("RULE-SYN-FLOOD")
            if "syn_count" not in features:
                unavail_features.add("syn_count")
            if "ack_count" not in features:
                unavail_features.add("ack_count")
        else:
            syn = float(features["syn_count"])
            ack = float(features["ack_count"])
            syn_ack = float(features.get("syn_ack_ratio", syn / max(ack, 1.0)))
            if syn >= 20.0 and ack == 0.0:
                matches.append(
                    RuleMatch(
                        rule_id="RULE-SYN-FLOOD",
                        name="TCP SYN Flood (Zero ACK)",
                        severity="HIGH",
                        description=f"Unidirectional SYN flood: {int(syn)} SYNs with 0 ACKs.",
                        matched_value=f"syn_count={int(syn)}, ack_count={int(ack)}",
                    )
                )
            elif syn >= 10.0 and (syn_ack >= 10.0 or (ack > 0 and syn / ack >= 10.0)):
                matches.append(
                    RuleMatch(
                        rule_id="RULE-SYN-FLOOD",
                        name="TCP SYN Flood (High SYN/ACK Ratio)",
                        severity="HIGH",
                        description=f"Disproportionate SYN-to-ACK ratio: {int(syn)} SYNs to {int(ack)} ACKs.",
                        matched_value=f"syn_count={int(syn)}, ack_count={int(ack)}, ratio={syn_ack:.2f}",
                    )
                )

        # 2. Check RULE-PORT-SCAN requirements
        if "syn_count" not in features or "packet_length_mean" not in features:
            unavail_rules.add("RULE-PORT-SCAN")
            if "syn_count" not in features:
                unavail_features.add("syn_count")
            if "packet_length_mean" not in features:
                unavail_features.add("packet_length_mean")
        else:
            syn = float(features["syn_count"])
            mean_len = float(features["packet_length_mean"])
            ack = float(features.get("ack_count", 0.0))
            if syn >= 5.0 and mean_len <= 60.0 and ack == 0.0:
                matches.append(
                    RuleMatch(
                        rule_id="RULE-PORT-SCAN",
                        name="Single-Flow Port Scan Probe",
                        severity="MEDIUM",
                        description=f"Port scan probe signature: {int(syn)} SYNs with small packet mean {mean_len:.1f} bytes.",
                        matched_value=f"syn_count={int(syn)}, packet_length_mean={mean_len:.1f}",
                    )
                )

        # 3. Check RULE-HIGH-RATE-BURST requirements
        if "flow_packets_per_s" not in features or "flow_bytes_per_s" not in features:
            unavail_rules.add("RULE-HIGH-RATE-BURST")
            if "flow_packets_per_s" not in features:
                unavail_features.add("flow_packets_per_s")
            if "flow_bytes_per_s" not in features:
                unavail_features.add("flow_bytes_per_s")
        else:
            pps = float(features["flow_packets_per_s"])
            bps = float(features["flow_bytes_per_s"])
            if pps >= 50000.0:
                matches.append(
                    RuleMatch(
                        rule_id="RULE-HIGH-RATE-BURST",
                        name="High Volumetric Packet Rate Burst",
                        severity="HIGH",
                        description=f"Extreme packet rate burst: {pps:.1f} pkts/s (threshold: 50,000 pkts/s).",
                        matched_value=f"flow_packets_per_s={pps:.1f}",
                    )
                )
            elif bps >= 50000000.0:
                matches.append(
                    RuleMatch(
                        rule_id="RULE-HIGH-RATE-BURST",
                        name="High Volumetric Byte Rate Burst",
                        severity="HIGH",
                        description=f"Extreme byte rate burst: {bps / 1e6:.1f} MB/s (threshold: 50 MB/s).",
                        matched_value=f"flow_bytes_per_s={bps:.1f}",
                    )
                )

        # 4. Check RULE-IP-SPOOF-RESERVED requirements
        if endpoints and "src_ip" in endpoints and "dst_ip" in endpoints:
            src_ip = str(endpoints["src_ip"]).strip()
            dst_ip = str(endpoints["dst_ip"]).strip()
            if src_ip in ("0.0.0.0", "255.255.255.255"):
                matches.append(
                    RuleMatch(
                        rule_id="RULE-IP-SPOOF-RESERVED",
                        name="Reserved/Broadcast Source IP on TCP",
                        severity="HIGH",
                        description=f"Illegal source IP {src_ip} initiating connection.",
                        matched_value=f"src_ip={src_ip}",
                    )
                )
            elif src_ip.startswith("127.") and not dst_ip.startswith("127."):
                matches.append(
                    RuleMatch(
                        rule_id="RULE-IP-SPOOF-RESERVED",
                        name="Cross-Interface Loopback Spoofing",
                        severity="HIGH",
                        description=f"Spoofed loopback source IP {src_ip} targeting {dst_ip}.",
                        matched_value=f"src_ip={src_ip}, dst_ip={dst_ip}",
                    )
                )
        else:
            unavail_rules.add("RULE-IP-SPOOF-RESERVED")
            unavail_features.add("src_ip/dst_ip")

        # 5. Check RULE-PORT-SCAN-MULTI-FLOW requirements
        if endpoints and "src_ip" in endpoints and "dst_ip" in endpoints and "dst_port" in endpoints:
            src_ip = str(endpoints["src_ip"]).strip()
            dst_ip = str(endpoints["dst_ip"]).strip()
            dst_port = int(endpoints["dst_port"])
            ts = float(endpoints.get("timestamp", time.monotonic()))
            syn_c = float(features.get("syn_count", 1.0))
            ack_c = float(features.get("ack_count", 0.0))
            corr_res = self.port_scan_correlator.record_probe(
                source_ip=src_ip,
                dest_ip=dst_ip,
                dest_port=dst_port,
                timestamp=ts,
                is_syn=syn_c > 0,
                is_ack=ack_c > 0,
            )
            if corr_res and corr_res.is_port_scan:
                matches.append(
                    RuleMatch(
                        rule_id=corr_res.rule_id,
                        name="Multi-Flow Port Scan Correlation",
                        severity=corr_res.severity,
                        description=corr_res.description,
                        matched_value=f"unique_ports={corr_res.unique_ports_count}, target={corr_res.target_ip}",
                    )
                )
        else:
            unavail_rules.add("RULE-PORT-SCAN-MULTI-FLOW")
            unavail_features.add("dst_port")

        # 6. Check RULE-TCP-INVALID-FLAGS requirements (requires packet-level flags)
        has_syn_fin = bool(features.get("has_syn_fin", False))
        has_syn_rst = bool(features.get("has_syn_rst", False))
        has_xmas = bool(features.get("has_xmas_flags", False))
        has_null = bool(features.get("has_null_flags", False))
        invalid_flags_count = int(features.get("invalid_flags_count", 0))

        if has_syn_fin:
            matches.append(
                RuleMatch(
                    rule_id="RULE-TCP-INVALID-FLAGS",
                    name="TCP Invalid Flags (SYN+FIN)",
                    severity="HIGH",
                    description="Simultaneous SYN and FIN flags set in packet.",
                    matched_value="SYN+FIN",
                )
            )
        elif has_syn_rst:
            matches.append(
                RuleMatch(
                    rule_id="RULE-TCP-INVALID-FLAGS",
                    name="TCP Invalid Flags (SYN+RST)",
                    severity="HIGH",
                    description="Simultaneous SYN and RST flags set in packet.",
                    matched_value="SYN+RST",
                )
            )
        elif has_xmas:
            matches.append(
                RuleMatch(
                    rule_id="RULE-TCP-INVALID-FLAGS",
                    name="TCP Xmas Scan Flags",
                    severity="HIGH",
                    description="Xmas scan flags (FIN+PSH+URG) set in packet.",
                    matched_value="FIN+PSH+URG",
                )
            )
        elif has_null:
            matches.append(
                RuleMatch(
                    rule_id="RULE-TCP-INVALID-FLAGS",
                    name="TCP NULL Scan Flags",
                    severity="HIGH",
                    description="NULL scan flags (zero control flags) in packet.",
                    matched_value="NULL",
                )
            )
        elif invalid_flags_count > 0:
            matches.append(
                RuleMatch(
                    rule_id="RULE-TCP-INVALID-FLAGS",
                    name="TCP Invalid Flag Anomaly",
                    severity="HIGH",
                    description=f"Illegal TCP flag combination ({invalid_flags_count} packet(s)).",
                    matched_value=f"invalid_flags_count={invalid_flags_count}",
                )
            )
        elif not any(k in features for k in ("has_syn_fin", "has_syn_rst", "has_xmas_flags", "has_null_flags", "invalid_flags_count")):
            # R10 summary features cannot determine per-packet simultaneous flag violations
            unavail_rules.add("RULE-TCP-INVALID-FLAGS")
            unavail_features.add("packet_tcp_flags")

        # 7. Check RULE-ICMP-FLOOD requirements
        proto = int(features.get("protocol", endpoints.get("protocol", 6) if endpoints else 6))
        if proto == 1:
            pkt_cnt = int(features.get("packet_count", features.get("flow_packets_per_s", 0.0)))
            if pkt_cnt >= 20:
                matches.append(
                    RuleMatch(
                        rule_id="RULE-ICMP-FLOOD",
                        name="ICMP Burst / Flood",
                        severity="MEDIUM",
                        description=f"High-volume ICMP traffic burst: {pkt_cnt} packets in single flow.",
                        matched_value=f"packet_count={pkt_cnt}, protocol=ICMP",
                    )
                )
        else:
            unavail_rules.add("RULE-ICMP-FLOOD")

        # 8. Check RULE-SLOW-HTTP-DOS requirements
        req_slow = ("flow_duration_ms", "flow_packets_per_s", "flow_bytes_per_s", "packet_length_mean", "syn_count", "ack_count")
        missing_slow = [k for k in req_slow if k not in features]
        if missing_slow or not (endpoints and "src_ip" in endpoints and "dst_ip" in endpoints and "dst_port" in endpoints and "src_port" in endpoints):
            unavail_rules.add("RULE-SLOW-HTTP-DOS")
            for k in missing_slow:
                unavail_features.add(k)
        elif proto == 6:
            dur_ms = float(features["flow_duration_ms"])
            pps = float(features["flow_packets_per_s"])
            bps = float(features["flow_bytes_per_s"])
            mean_len = float(features["packet_length_mean"])
            syn_c = float(features["syn_count"])
            ack_c = float(features["ack_count"])
            rst_c = float(features.get("rst_count", 0.0))
            est_pkts = float(features.get("packet_count", pps * (dur_ms / 1000.0)))
            if (
                syn_c >= 1.0
                and ack_c >= 2.0
                and rst_c == 0.0
                and dur_ms >= 4500.0
                and 0.0 < est_pkts <= 15.0
                and pps <= 3.0
                and bps <= 500.0
                and mean_len <= 350.0
            ):
                assert endpoints is not None
                corr_res = self.slow_http_correlator.record_slow_flow(
                    source_ip=str(endpoints["src_ip"]).strip(),
                    dest_ip=str(endpoints["dst_ip"]).strip(),
                    source_port=int(endpoints["src_port"]),
                    dest_port=int(endpoints["dst_port"]),
                    timestamp=float(endpoints.get("timestamp", time.monotonic())),
                )
                if corr_res and corr_res.is_slow_http:
                    matches.append(
                        RuleMatch(
                            rule_id=corr_res.rule_id,
                            name="Slow HTTP DoS / Held-Session Exhaustion",
                            severity=corr_res.severity,
                            description=corr_res.description,
                            matched_value=f"distinct_sockets={corr_res.distinct_sockets}, target={corr_res.target_ip}:{corr_res.target_port}",
                        )
                    )

        self.last_unavailable_features = sorted(list(unavail_features))
        self.last_unavailable_rules = sorted(list(unavail_rules))

        return matches, self.last_unavailable_features, self.last_unavailable_rules

    def evaluate_features(
        self,
        features: dict[str, float],
        endpoints: dict[str, Any] | None = None,
    ) -> list[RuleMatch]:
        """Evaluate deterministic rules against a feature dictionary, returning matched rules."""
        matches, _, _ = self.evaluate_features_detailed(features, endpoints=endpoints)
        return matches

    def list_rules(self) -> list[dict[str, Any]]:
        """Return serializable summary of all registered rules."""
        return [
            {
                "rule_id": r.rule_id,
                "name": r.name,
                "severity": r.severity,
                "description": r.description,
            }
            for r in self.rules
        ]
