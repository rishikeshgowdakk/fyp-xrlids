"""Canonical context-aware 18-feature contract (LIVE_CTX_V1) for offline PCAP & live capture.

Preserves frozen R10_FEATURES untouched while adding wire-level protocol, packet count,
half-open indicator, and sliding-window per-source behavioral context computable
identically from any PcapReader / LiveLabMonitor PacketInfo stream.

Zero IP addresses or raw port numbers are exposed as model features (D-002 safe).
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import threading
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from xrlids.demo.flow import Flow

LIVE_CTX_V1_CONTRACT_ID = "LIVE_CTX_V1"

LIVE_CTX_V1_FEATURES: tuple[str, ...] = (
    # 10 R10 base wire statistics computed identically from Flow.to_features()
    "flow_duration_ms",
    "flow_packets_per_s",
    "flow_bytes_per_s",
    "packet_length_mean",
    "packet_length_std",
    "syn_count",
    "ack_count",
    "rst_count",
    "fin_count",
    "syn_ack_ratio",
    # 8 protocol & cross-flow sliding-window behavioral features (zero IP/port identifiers)
    "protocol",
    "packet_count",
    "is_half_open",
    "src_unique_dst_ports_10s",
    "src_syn_only_flows_5s",
    "src_udp_pkts_5s",
    "src_icmp_pkts_5s",
    "src_slow_tcp_sockets_15s",
)


def live_ctx_v1_schema_hash() -> str:
    """Return deterministic SHA-256 hash over ordered LIVE_CTX_V1 feature names."""
    return hashlib.sha256(",".join(LIVE_CTX_V1_FEATURES).encode("utf-8")).hexdigest()


@dataclass
class _FlowSeenRecord:
    ts: float
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    packets: int
    syn_count: int
    ack_count: int
    invalid_flags_count: int
    is_slow_candidate: bool


class LiveContextExtractor:
    """Identical offline & live extractor producing LIVE_CTX_V1 vectors from Flow objects.

    Deduplicates repeated mid-flow snapshots of the same 5-tuple so sliding-window
    packet and flow aggregates match regardless of snapshot cadence.
    """

    def __init__(self, max_tracked_sources: int = 4096) -> None:
        self.max_tracked_sources = max(32, int(max_tracked_sources))
        # src_ip -> OrderedDict[flow_5tuple_sig, _FlowSeenRecord]
        self._by_source: OrderedDict[str, OrderedDict[tuple[str, int, str, int, int], _FlowSeenRecord]] = OrderedDict()
        self._lock = threading.RLock()

    def reset(self) -> None:
        """Clear accumulated sliding-window source state."""
        with self._lock:
            self._by_source.clear()

    def recent_same_target_tcp_connections(
        self, src_ip: str, dst_ip: str, dst_port: int, now: float, window_s: float = 5.0
    ) -> int:
        """Count distinct TCP source ports opened by src_ip to (dst_ip, dst_port) within window_s."""
        cutoff = float(now) - float(window_s)
        clean_src = (src_ip or "").strip()
        clean_dst = (dst_ip or "").strip()
        with self._lock:
            records = self._by_source.get(clean_src)
            if not records:
                return 0
            return len({
                r.src_port
                for r in records.values()
                if r.ts >= cutoff and r.protocol == 6 and r.dst_ip == clean_dst and r.dst_port == int(dst_port) and r.src_port > 0
            })

    def extract(self, flow: Flow) -> dict[str, float]:
        """Compute full 18-feature LIVE_CTX_V1 dictionary for a completed or snapshot Flow."""
        base = flow.to_features()
        proto = int(flow.key.protocol)
        pkt_count = int(flow.packet_count)
        syn_c = int(flow.syn_count)
        ack_c = int(flow.ack_count)
        rst_c = int(flow.rst_count)
        invalid_c = int(getattr(flow, "invalid_flags_count", 0))
        is_half_open = 1.0 if (proto == 6 and syn_c > 0 and ack_c == 0) else 0.0

        src_ip = (flow.source_first_ip or flow.key.endpoint_a).strip()
        dst_ip = (flow.dest_first_ip or flow.key.endpoint_b).strip()
        src_port = int(flow.source_first_port or flow.key.port_a)
        dst_port = int(flow.dest_first_port or flow.key.port_b)
        now = float(getattr(flow, "last_time", getattr(flow, "start_time", time.time())))

        dur_ms = float(base["flow_duration_ms"])
        pps = float(base["flow_packets_per_s"])
        bps = float(base["flow_bytes_per_s"])
        mean_len = float(base["packet_length_mean"])
        is_slow_cand = bool(
            proto == 6
            and syn_c >= 1
            and ack_c >= 2
            and rst_c == 0
            and dur_ms >= 4500.0
            and 0 < pkt_count <= 15
            and pps <= 3.0
            and bps <= 500.0
            and mean_len <= 350.0
        )

        # Preserve pre-computed window counts only for flows that supply explicit endpoint metadata;
        # always update sliding-window tracker identically in offline and live runs.
        with self._lock:
            if src_ip in self._by_source:
                records = self._by_source[src_ip]
                self._by_source.move_to_end(src_ip)
            else:
                if len(self._by_source) >= self.max_tracked_sources:
                    self._by_source.popitem(last=False)
                records = OrderedDict()
                self._by_source[src_ip] = records

            # Prune records older than max window (15.0s) using current flow timestamp
            cutoff_15 = now - 15.0
            stale = [sig for sig, rec in records.items() if rec.ts < cutoff_15]
            for sig in stale:
                del records[sig]

            sig = (src_ip, src_port, dst_ip, dst_port, proto)
            prev = records.get(sig)
            if prev is None:
                records[sig] = _FlowSeenRecord(
                    ts=now,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    protocol=proto,
                    packets=pkt_count,
                    syn_count=syn_c,
                    ack_count=ack_c,
                    invalid_flags_count=invalid_c,
                    is_slow_candidate=is_slow_cand,
                )
            else:
                prev.ts = max(prev.ts, now)
                prev.packets = max(prev.packets, pkt_count)
                prev.syn_count = max(prev.syn_count, syn_c)
                prev.ack_count = max(prev.ack_count, ack_c)
                prev.invalid_flags_count = max(prev.invalid_flags_count, invalid_c)
                prev.is_slow_candidate = prev.is_slow_candidate or is_slow_cand

            cutoff_10 = now - 10.0
            cutoff_5 = now - 5.0
            scanned_ports_10s: set[int] = set()
            syn_only_flows_5s: set[tuple[str, int, int]] = set()
            udp_pkts_5s = 0
            icmp_pkts_5s = 0
            slow_sockets_15s: set[tuple[str, int, int]] = set()

            for r in records.values():
                if r.ts >= cutoff_10 and r.protocol == 6 and (r.syn_count > 0 or r.invalid_flags_count > 0) and r.dst_port > 0:
                    scanned_ports_10s.add(r.dst_port)
                if r.ts >= cutoff_5:
                    if r.protocol == 6 and r.syn_count > 0 and r.ack_count == 0:
                        syn_only_flows_5s.add((r.dst_ip, r.dst_port, r.src_port))
                    elif r.protocol == 17:
                        udp_pkts_5s += r.packets
                    elif r.protocol == 1:
                        icmp_pkts_5s += r.packets
                if r.ts >= cutoff_15 and r.is_slow_candidate and r.src_port > 0 and r.dst_port > 0:
                    slow_sockets_15s.add((r.dst_ip, r.dst_port, r.src_port))

        out: dict[str, float] = {k: float(base[k]) for k in base}
        out.update(
            {
                "protocol": float(proto),
                "packet_count": float(pkt_count),
                "is_half_open": float(is_half_open),
                "src_unique_dst_ports_10s": float(len(scanned_ports_10s)),
                "src_syn_only_flows_5s": float(len(syn_only_flows_5s)),
                "src_udp_pkts_5s": float(udp_pkts_5s),
                "src_icmp_pkts_5s": float(icmp_pkts_5s),
                "src_slow_tcp_sockets_15s": float(len(slow_sockets_15s)),
            }
        )
        return out
