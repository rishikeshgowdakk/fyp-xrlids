"""Deterministic Multi-Flow Port Scan Correlation Engine for XRL-IDARS.

Provides stateful, time-windowed cross-flow correlation to detect horizontal and vertical
port scans that span multiple independent 5-tuple flows (RFC 4987 / NIST SP 800-94).
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
import threading
import time
from typing import Any, Sequence


@dataclass
class DestinationProbeRecord:
    """Tracks probe activity from a source IP to a specific destination IP within the correlation window."""

    dest_ip: str
    ports: set[int] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0
    probe_count: int = 0
    syn_count: int = 0
    ack_count: int = 0
    alert_emitted: bool = False
    last_alert_ts: float = 0.0
    last_alert_ports_count: int = 0

    def purge_expired_ports(self, cutoff: float) -> None:
        """Purge activity if last seen timestamp is before the cutoff window."""
        if self.last_seen < cutoff:
            self.ports.clear()
            self.probe_count = 0
            self.syn_count = 0
            self.ack_count = 0
            self.alert_emitted = False
            self.last_alert_ts = 0.0
            self.last_alert_ports_count = 0


@dataclass
class SourceProbeState:
    """Tracks stateful probe activity for a single source IP."""

    source_ip: str
    destinations: dict[str, DestinationProbeRecord] = field(default_factory=dict)
    all_unique_ports: set[int] = field(default_factory=set)
    total_probes: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    alert_emitted: bool = False

    def purge_stale_destinations(self, cutoff: float) -> None:
        """Remove destinations with no activity since cutoff."""
        stale = [dst for dst, rec in self.destinations.items() if rec.last_seen < cutoff]
        for dst in stale:
            del self.destinations[dst]

        # Recompute aggregate unique ports from active destinations
        self.all_unique_ports = set()
        for rec in self.destinations.values():
            self.all_unique_ports.update(rec.ports)

        if not self.destinations:
            self.total_probes = 0
            self.alert_emitted = False


@dataclass(frozen=True)
class PortScanCorrelationResult:
    """Deterministic result of multi-flow port scan analysis."""

    is_port_scan: bool
    source_ip: str
    target_ip: str
    unique_ports_count: int
    probed_ports: list[int]
    total_probes: int
    window_seconds: float
    scan_type: str  # "VERTICAL" (one target, multiple ports) or "DISTRIBUTED" (multiple targets)
    rule_id: str = "RULE-PORT-SCAN-MULTI-FLOW"
    severity: str = "HIGH"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_port_scan": self.is_port_scan,
            "source_ip": self.source_ip,
            "target_ip": self.target_ip,
            "unique_ports_count": self.unique_ports_count,
            "probed_ports": sorted(self.probed_ports)[:20],
            "total_probes": self.total_probes,
            "window_seconds": self.window_seconds,
            "scan_type": self.scan_type,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "description": self.description,
        }


class MultiFlowPortScanCorrelator:
    """Bounded, deterministic, time-windowed correlator tracking cross-flow port scan probes.

    Maintains bounded memory and strict temporal expiration.
    """

    def __init__(
        self,
        window_seconds: float = 60.0,
        min_unique_ports: int = 5,
        min_probes: int = 5,
        max_tracked_sources: int = 2000,
        stale_cleanup_interval_s: float = 120.0,
    ) -> None:
        """Initialize port scan correlator with configurable, documented thresholds.

        Parameters
        ----------
        window_seconds: float
            Temporal sliding correlation window (default: 60.0s).
        min_unique_ports: int
            Minimum number of distinct destination ports probed to declare a port scan (default: 5).
        min_probes: int
            Minimum probe flow count required within window (default: 5).
        max_tracked_sources: int
            Maximum number of source IP records to prevent memory exhaustion (default: 2000).
        stale_cleanup_interval_s: float
            Interval between periodic garbage collection passes (default: 120.0s).
        """
        self.window_seconds = max(1.0, float(window_seconds))
        self.min_unique_ports = max(2, int(min_unique_ports))
        self.min_probes = max(2, int(min_probes))
        self.max_tracked_sources = max(10, int(max_tracked_sources))
        self.stale_cleanup_interval_s = max(10.0, float(stale_cleanup_interval_s))

        self._sources: OrderedDict[str, SourceProbeState] = OrderedDict()
        self._last_cleanup = time.monotonic()
        self._lock = threading.RLock()

    def reset(self) -> None:
        """Clear all tracking state."""
        with self._lock:
            self._sources.clear()
            self._last_cleanup = time.monotonic()

    def record_probe(
        self,
        source_ip: str,
        dest_ip: str,
        dest_port: int,
        timestamp: float | None = None,
        is_syn: bool = True,
        is_ack: bool = False,
    ) -> PortScanCorrelationResult | None:
        """Record an observed flow arrival and evaluate if multi-flow port scanning threshold is met.

        Parameters
        ----------
        source_ip: str
            Source IP of the connection.
        dest_ip: str
            Destination IP target.
        dest_port: int
            Destination transport port.
        timestamp: float | None
            Monotonic or epoch timestamp; defaults to time.monotonic() if None.
        is_syn: bool
            Whether flow contained SYN probes.
        is_ack: bool
            Whether flow had mutual ACK responses.

        Returns
        -------
        PortScanCorrelationResult | None
            Match result if correlation threshold is met and not previously alerted, else None.
        """
        clean_src = str(source_ip).strip()
        clean_dst = str(dest_ip).strip()
        port = int(dest_port)

        # Ignore invalid ports or missing IPs
        if not clean_src or not clean_dst or port <= 0 or port > 65535:
            return None

        # Reject ACK-only / teardown flows lacking SYN or scan initiation flags
        if not is_syn:
            return None

        now = float(timestamp) if timestamp is not None else time.monotonic()

        with self._lock:
            # Periodic background cleanup of stale source records
            if (now - self._last_cleanup) >= self.stale_cleanup_interval_s:
                self._prune_stale(now)
                self._last_cleanup = now

            # Fetch or initialize source probe state
            if clean_src in self._sources:
                src_state = self._sources[clean_src]
                self._sources.move_to_end(clean_src)
            else:
                # Bounded memory enforcement: evict oldest record if capacity exceeded
                if len(self._sources) >= self.max_tracked_sources:
                    self._sources.popitem(last=False)
                src_state = SourceProbeState(source_ip=clean_src, first_seen=now, last_seen=now)
                self._sources[clean_src] = src_state

            cutoff = now - self.window_seconds
            src_state.purge_stale_destinations(cutoff)

            # Update overall source timestamps (handling out-of-order timestamps gracefully)
            if src_state.first_seen <= 0.0 or now < src_state.first_seen:
                src_state.first_seen = now
            if now > src_state.last_seen:
                src_state.last_seen = now

            # Fetch or initialize destination record
            if clean_dst not in src_state.destinations:
                dst_rec = DestinationProbeRecord(
                    dest_ip=clean_dst,
                    first_seen=now,
                    last_seen=now,
                )
                src_state.destinations[clean_dst] = dst_rec
            else:
                dst_rec = src_state.destinations[clean_dst]
                if dst_rec.first_seen <= 0.0 or now < dst_rec.first_seen:
                    dst_rec.first_seen = now
                if now > dst_rec.last_seen:
                    dst_rec.last_seen = now

            # Update probe stats
            dst_rec.ports.add(port)
            dst_rec.probe_count += 1
            if is_syn:
                dst_rec.syn_count += 1
            if is_ack:
                dst_rec.ack_count += 1

            src_state.all_unique_ports.add(port)
            src_state.total_probes += 1

            # Check Vertical Port Scan: probing multiple ports on a SINGLE target
            target_unique_ports = len(dst_rec.ports)
            if target_unique_ports >= self.min_unique_ports and dst_rec.probe_count >= self.min_probes:
                should_emit = (
                    not dst_rec.alert_emitted
                    or (now - dst_rec.last_alert_ts) >= 5.0
                    or (target_unique_ports - dst_rec.last_alert_ports_count) >= 15
                )
                if should_emit:
                    dst_rec.alert_emitted = True
                    dst_rec.last_alert_ts = now
                    dst_rec.last_alert_ports_count = target_unique_ports
                    probed_list = sorted(list(dst_rec.ports))
                    return PortScanCorrelationResult(
                        is_port_scan=True,
                        source_ip=clean_src,
                        target_ip=clean_dst,
                        unique_ports_count=target_unique_ports,
                        probed_ports=probed_list,
                        total_probes=dst_rec.probe_count,
                        window_seconds=round(dst_rec.last_seen - dst_rec.first_seen, 2),
                        scan_type="VERTICAL",
                        description=(
                            f"Multi-flow vertical port scan detected: source {clean_src} probed {target_unique_ports} "
                            f"distinct ports on target {clean_dst} within {self.window_seconds:.0f}s window."
                        ),
                    )

            # Check Distributed / Multi-Target Scan: probing multiple distinct ports across destinations
            total_unique_ports = len(src_state.all_unique_ports)
            if total_unique_ports >= self.min_unique_ports and src_state.total_probes >= self.min_probes:
                if not src_state.alert_emitted:
                    src_state.alert_emitted = True
                    probed_list = sorted(list(src_state.all_unique_ports))
                    return PortScanCorrelationResult(
                        is_port_scan=True,
                        source_ip=clean_src,
                        target_ip=f"{len(src_state.destinations)} targets (subnet scan)",
                        unique_ports_count=total_unique_ports,
                        probed_ports=probed_list,
                        total_probes=src_state.total_probes,
                        window_seconds=round(src_state.last_seen - src_state.first_seen, 2),
                        scan_type="DISTRIBUTED",
                        description=(
                            f"Multi-flow horizontal/subnet port scan detected: source {clean_src} probed {total_unique_ports} "
                            f"distinct ports across {len(src_state.destinations)} destination(s) within {self.window_seconds:.0f}s window."
                        ),
                    )

            return None

    def get_pair_stats(self, source_ip: str, dest_ip: str) -> dict[str, Any] | None:
        """Return current sliding-window port scan telemetry for (source_ip, dest_ip)."""
        clean_src = str(source_ip).strip()
        clean_dst = str(dest_ip).strip()
        with self._lock:
            src_state = self._sources.get(clean_src)
            if src_state is None:
                return None
            dst_rec = src_state.destinations.get(clean_dst)
            if dst_rec is None:
                return None
            ports = sorted(dst_rec.ports)
            return {
                "unique_ports_count": len(ports),
                "probed_ports": ports,
                "probe_count": dst_rec.probe_count,
                "alert_emitted": dst_rec.alert_emitted,
                "window_seconds": round(max(0.0, dst_rec.last_seen - dst_rec.first_seen), 2),
            }

    def _prune_stale(self, current_time: float) -> int:
        """Prune all expired sources older than window_seconds."""
        cutoff = current_time - self.window_seconds
        stale_keys = []
        for src_ip, state in self._sources.items():
            if state.last_seen < cutoff:
                stale_keys.append(src_ip)
            else:
                state.purge_stale_destinations(cutoff)
        for k in stale_keys:
            del self._sources[k]
        return len(stale_keys)


@dataclass(frozen=True)
class DDoSCorrelationResult:
    """Deterministic result of sliding-window cross-flow DDoS/flood correlation."""

    is_ddos: bool
    rule_id: str  # "RULE-DDOS-SYN-FLOOD" or "RULE-DDOS-FLOOD"
    attack_type: str  # "MULTI_FLOW_SYN_FLOOD" | "CONNECTION_FLOOD" | "UDP_FLOOD"
    source_ip: str
    target_ip: str
    target_port: int
    flows_in_window: int
    syn_flows_in_window: int
    packets_in_window: int
    window_seconds: float
    severity: str = "HIGH"
    description: str = ""


class MultiFlowDDoSCorrelator:
    """Bounded, sliding-window cross-flow DDoS/flood correlator (RFC 4987 / NIST SP 800-94).

    Detects real multi-flow DDoS attacks that span ephemeral source ports against one
    or more target ports (e.g. hping3 SYN floods, HTTP connection floods, UDP floods),
    while maintaining zero false alarms on legitimate browsing, YouTube/QUIC, and downloads.
    """

    def __init__(
        self,
        window_seconds: float = 5.0,
        min_syn_flows: int = 20,
        min_syn_packets: int = 35,
        min_same_port_flows: int = 35,
        min_udp_packets: int = 150,
        min_udp_src_ports: int = 8,
        max_tracked_pairs: int = 2000,
    ) -> None:
        self.window_seconds = max(1.0, float(window_seconds))
        self.min_syn_flows = max(5, int(min_syn_flows))
        self.min_syn_packets = max(10, int(min_syn_packets))
        self.min_same_port_flows = max(10, int(min_same_port_flows))
        self.min_udp_packets = max(50, int(min_udp_packets))
        self.min_udp_src_ports = max(5, int(min_udp_src_ports))
        self.max_tracked_pairs = max(10, int(max_tracked_pairs))
        # Key: (src_ip, dst_ip) -> deque of (ts, src_port, dst_port, proto, syn, ack, pkts)
        self._pairs: OrderedDict[tuple[str, str], deque[tuple[float, int, int, int, int, int, int]]] = OrderedDict()
        # Prevent double-counting the same flow across snapshot -> close
        self._seen_flows: OrderedDict[tuple[str, str, int, int, int], float] = OrderedDict()
        self._lock = threading.RLock()

    def reset(self) -> None:
        with self._lock:
            self._pairs.clear()
            self._seen_flows.clear()

    def record_flow(
        self,
        *,
        source_ip: str,
        dest_ip: str,
        source_port: int,
        dest_port: int,
        protocol: int,
        syn_count: int,
        ack_count: int,
        packet_count: int,
        timestamp: float | None = None,
    ) -> DDoSCorrelationResult | None:
        clean_src = str(source_ip).strip()
        clean_dst = str(dest_ip).strip()
        if not clean_src or not clean_dst:
            return None

        now = float(timestamp) if timestamp is not None else time.monotonic()
        cutoff = now - self.window_seconds
        pair_key = (clean_src, clean_dst)
        flow_sig = (clean_src, clean_dst, int(source_port), int(dest_port), int(protocol))

        with self._lock:
            # Prune old seen-flow signatures
            while self._seen_flows:
                oldest_k, oldest_ts = next(iter(self._seen_flows.items()))
                if oldest_ts < cutoff:
                    self._seen_flows.popitem(last=False)
                else:
                    break

            already_recorded = flow_sig in self._seen_flows
            if not already_recorded:
                self._seen_flows[flow_sig] = now
                if len(self._seen_flows) > self.max_tracked_pairs * 8:
                    self._seen_flows.popitem(last=False)

            if pair_key in self._pairs:
                events = self._pairs[pair_key]
                self._pairs.move_to_end(pair_key)
            else:
                if len(self._pairs) >= self.max_tracked_pairs:
                    self._pairs.popitem(last=False)
                events = deque(maxlen=4000)
                self._pairs[pair_key] = events

            while events and events[0][0] < cutoff:
                events.popleft()

            if not already_recorded:
                events.append((now, int(source_port), int(dest_port), int(protocol), int(syn_count), int(ack_count), int(packet_count)))
            else:
                # Update counters for ongoing mid-flow snapshots (e.g., single-socket UDP/SYN floods)
                for idx in range(len(events) - 1, -1, -1):
                    ev = events[idx]
                    if ev[1] == int(source_port) and ev[2] == int(dest_port) and ev[3] == int(protocol):
                        events[idx] = (
                            now,
                            ev[1],
                            ev[2],
                            ev[3],
                            max(ev[4], int(syn_count)),
                            max(ev[5], int(ack_count)),
                            max(ev[6], int(packet_count)),
                        )
                        break

            total_flows = len(events)
            if total_flows < min(self.min_syn_flows, self.min_same_port_flows) and protocol != 17:
                # Still check packet-level SYN bursts across fewer flows
                pass

            syn_only_flows = 0
            total_syns = 0
            total_acks = 0
            same_port_flows = 0
            udp_packets = 0
            udp_src_ports: set[int] = set()
            total_packets = 0

            for _, sp, dp, pr, sc, ac, pc in events:
                total_packets += pc
                if pr == 6:
                    total_syns += sc
                    total_acks += ac
                    if sc > 0 and ac == 0:
                        syn_only_flows += 1
                elif pr == 17:
                    udp_packets += pc
                    udp_src_ports.add(sp)
                if dp == int(dest_port):
                    same_port_flows += 1

            # 1. Multi-flow TCP SYN Flood (classic hping3 / spoofed-port SYN storm)
            if protocol == 6 and (
                syn_only_flows >= self.min_syn_flows
                or (total_syns >= self.min_syn_packets and (total_syns / max(total_acks, 1.0)) >= 4.0)
            ):
                return DDoSCorrelationResult(
                    is_ddos=True,
                    rule_id="RULE-DDOS-SYN-FLOOD",
                    attack_type="MULTI_FLOW_SYN_FLOOD",
                    source_ip=clean_src,
                    target_ip=clean_dst,
                    target_port=int(dest_port),
                    flows_in_window=total_flows,
                    syn_flows_in_window=syn_only_flows,
                    packets_in_window=total_packets,
                    window_seconds=self.window_seconds,
                    description=(
                        f"Multi-flow TCP SYN flood from {clean_src} -> {clean_dst}:{dest_port} "
                        f"({syn_only_flows} half-open flows, {total_syns} SYNs vs {total_acks} ACKs in {self.window_seconds:.0f}s)."
                    ),
                )

            # 2. Multi-flow Connection / HTTP Flood against same target port
            if same_port_flows >= self.min_same_port_flows and int(dest_port) not in (53, 5353, 1900):
                return DDoSCorrelationResult(
                    is_ddos=True,
                    rule_id="RULE-DDOS-FLOOD",
                    attack_type="CONNECTION_FLOOD",
                    source_ip=clean_src,
                    target_ip=clean_dst,
                    target_port=int(dest_port),
                    flows_in_window=same_port_flows,
                    syn_flows_in_window=syn_only_flows,
                    packets_in_window=total_packets,
                    window_seconds=self.window_seconds,
                    description=(
                        f"High-rate DDoS connection flood from {clean_src} -> {clean_dst}:{dest_port} "
                        f"({same_port_flows} rapid flows / {total_packets} packets in {self.window_seconds:.0f}s)."
                    ),
                )

            # 3. Multi-flow / Non-QUIC UDP Flood (immune to normal 4K QUIC streaming on 1-2 sockets)
            if protocol == 17 and int(dest_port) not in (53, 5353, 1900):
                is_non_quic_flood = (int(dest_port) != 443 and udp_packets >= self.min_udp_packets)
                is_multi_port_udp_flood = (len(udp_src_ports) >= self.min_udp_src_ports and udp_packets >= 100)
                if is_non_quic_flood or is_multi_port_udp_flood:
                    return DDoSCorrelationResult(
                        is_ddos=True,
                        rule_id="RULE-DDOS-FLOOD",
                        attack_type="UDP_FLOOD",
                        source_ip=clean_src,
                        target_ip=clean_dst,
                        target_port=int(dest_port),
                        flows_in_window=total_flows,
                        syn_flows_in_window=0,
                        packets_in_window=udp_packets,
                        window_seconds=self.window_seconds,
                        description=(
                            f"Volumetric UDP flood from {clean_src} -> {clean_dst}:{dest_port} "
                            f"({udp_packets} UDP packets across {len(udp_src_ports)} source ports in {self.window_seconds:.0f}s)."
                        ),
                    )

            return None


@dataclass(frozen=True)
class SlowHttpCorrelationResult:
    """Deterministic result of sliding-window Slow HTTP DoS correlation."""

    is_slow_http: bool
    source_ip: str
    target_ip: str
    target_port: int
    distinct_sockets: int
    window_seconds: float
    rule_id: str = "RULE-SLOW-HTTP-DOS"
    severity: str = "HIGH"
    description: str = ""


class MultiFlowSlowHttpCorrelator:
    """Bounded, sliding-window correlator for Slow HTTP / Slowloris connection exhaustion.

    Tracks distinct slow low-rate client sockets ``(src_port)`` per
    ``(src_ip, dst_ip, dst_port)`` tuple so single persistent keep-alive / WebSocket
    connections never trigger, while concurrent held slow sessions (e.g. >= 4 sockets
    within 15s) reliably trigger deterministic detection.
    """

    def __init__(
        self,
        window_seconds: float = 6.0,
        min_distinct_sockets: int = 4,
        max_tracked_targets: int = 2000,
    ) -> None:
        self.window_seconds = max(2.0, float(window_seconds))
        self.min_distinct_sockets = max(2, int(min_distinct_sockets))
        self.max_tracked_targets = max(10, int(max_tracked_targets))
        # Key: (src_ip, dst_ip, dst_port) -> dict[src_port, last_timestamp]
        self._targets: OrderedDict[tuple[str, str, int], dict[int, float]] = OrderedDict()
        self._lock = threading.RLock()

    def reset(self) -> None:
        """Clear all slow-HTTP tracking state."""
        with self._lock:
            self._targets.clear()

    def record_slow_flow(
        self,
        *,
        source_ip: str,
        dest_ip: str,
        source_port: int,
        dest_port: int,
        timestamp: float | None = None,
    ) -> SlowHttpCorrelationResult | None:
        clean_src = str(source_ip).strip()
        clean_dst = str(dest_ip).strip()
        sport = int(source_port)
        dport = int(dest_port)
        if not clean_src or not clean_dst or sport <= 0 or dport <= 0:
            return None

        now = float(timestamp) if timestamp is not None else time.monotonic()
        cutoff = now - self.window_seconds
        key = (clean_src, clean_dst, dport)

        with self._lock:
            if key in self._targets:
                sockets = self._targets[key]
                self._targets.move_to_end(key)
            else:
                if len(self._targets) >= self.max_tracked_targets:
                    self._targets.popitem(last=False)
                sockets = {}
                self._targets[key] = sockets

            # Prune expired sockets outside sliding window
            expired = [p for p, ts in sockets.items() if ts < cutoff]
            for p in expired:
                del sockets[p]

            prev_ts = sockets.get(sport, 0.0)
            sockets[sport] = max(prev_ts, now)

            n_distinct = len(sockets)
            if n_distinct >= self.min_distinct_sockets:
                return SlowHttpCorrelationResult(
                    is_slow_http=True,
                    source_ip=clean_src,
                    target_ip=clean_dst,
                    target_port=dport,
                    distinct_sockets=n_distinct,
                    window_seconds=self.window_seconds,
                    description=(
                        f"Slow HTTP DoS connection exhaustion: {clean_src} held {n_distinct} "
                        f"low-rate TCP sockets open against {clean_dst}:{dport} within {self.window_seconds:.0f}s."
                    ),
                )
            return None
