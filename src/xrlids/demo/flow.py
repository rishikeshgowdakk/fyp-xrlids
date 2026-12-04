"""Bidirectional flow accumulator computing exact R10 semantic features.

Matches the flow aggregation contract of CICFlowMeter/R10:
- Bidirectional 5-tuple canonicalization: (ip1, ip2, port1, port2, protocol)
- 120.0s idle timeout or TCP FIN/RST completion
- Produces identical 10 semantic features:
  1. flow_duration_ms
  2. flow_packets_per_s
  3. flow_bytes_per_s
  4. packet_length_mean
  5. packet_length_std
  6. syn_count
  7. ack_count
  8. rst_count
  9. fin_count
  10. syn_ack_ratio
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any, Generator, Sequence

import numpy as np

from xrlids.demo.pcap import PacketInfo
from xrlids.features.definitions import R10_FEATURES


@dataclass(frozen=True)
class FlowKey:
    """Canonical bidirectional flow key."""

    endpoint_a: str
    endpoint_b: str
    port_a: int
    port_b: int
    protocol: int

    @classmethod
    def from_packet(cls, pkt: PacketInfo) -> tuple[FlowKey, bool]:
        """Construct canonical FlowKey and return is_forward boolean."""
        ep1 = (pkt.src_ip, pkt.src_port)
        ep2 = (pkt.dst_ip, pkt.dst_port)
        if ep1 <= ep2:
            return cls(pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol), True
        return cls(pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.protocol), False


@dataclass
class Flow:
    """Aggregates packets belonging to a bidirectional network flow."""

    key: FlowKey
    start_time: float
    last_time: float
    packet_lengths: list[int] = field(default_factory=list)
    total_bytes: int = 0
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    is_closed: bool = False
    source_first_ip: str = ""
    source_first_port: int = 0
    dest_first_ip: str = ""
    dest_first_port: int = 0
    psh_count: int = 0
    urg_count: int = 0
    invalid_flags_count: int = 0
    has_syn_fin: bool = False
    has_syn_rst: bool = False
    has_null_flags: bool = False
    has_xmas_flags: bool = False
    is_partial: bool = False
    snapshot_seq: int = 0
    fast_path_triggered: bool = False
    closed_reason: str = ""
    capture_iface: str = ""
    connection_id: int = 0

    def snapshot(self, seq: int = 1, fast_path: bool = False) -> Flow:
        """Create a non-destructive read-only mid-flow snapshot preserving R10 semantics."""
        return Flow(
            key=self.key,
            start_time=self.start_time,
            last_time=self.last_time,
            packet_lengths=list(self.packet_lengths),
            total_bytes=self.total_bytes,
            syn_count=self.syn_count,
            ack_count=self.ack_count,
            rst_count=self.rst_count,
            fin_count=self.fin_count,
            is_closed=False,
            source_first_ip=self.source_first_ip,
            source_first_port=self.source_first_port,
            dest_first_ip=self.dest_first_ip,
            dest_first_port=self.dest_first_port,
            psh_count=self.psh_count,
            urg_count=self.urg_count,
            invalid_flags_count=self.invalid_flags_count,
            has_syn_fin=self.has_syn_fin,
            has_syn_rst=self.has_syn_rst,
            has_null_flags=self.has_null_flags,
            has_xmas_flags=self.has_xmas_flags,
            is_partial=True,
            snapshot_seq=seq,
            fast_path_triggered=fast_path,
            closed_reason="FAST_PATH_PACKET" if fast_path else "ACTIVE_SNAPSHOT",
            capture_iface=self.capture_iface,
            connection_id=self.connection_id,
        )

    def add_packet(self, pkt: PacketInfo, is_forward: bool) -> None:
        """Accumulate packet into flow statistics."""
        if not self.packet_lengths:
            self.start_time = pkt.timestamp
            self.source_first_ip = pkt.src_ip
            self.source_first_port = pkt.src_port
            self.dest_first_ip = pkt.dst_ip
            self.dest_first_port = pkt.dst_port
        if getattr(pkt, "capture_iface", "") and not self.capture_iface:
            self.capture_iface = pkt.capture_iface

        self.last_time = pkt.timestamp
        self.packet_lengths.append(pkt.packet_length)
        self.total_bytes += pkt.packet_length

        if pkt.is_tcp:
            if pkt.syn:
                self.syn_count += 1
            if pkt.ack:
                self.ack_count += 1
            if pkt.rst:
                self.rst_count += 1
                self.is_closed = True
            if pkt.fin:
                self.fin_count += 1
                self.is_closed = True
            if getattr(pkt, "psh", False):
                self.psh_count += 1
            if getattr(pkt, "urg", False):
                self.urg_count += 1

            is_syn_fin = bool(pkt.syn and pkt.fin)
            is_syn_rst = bool(pkt.syn and pkt.rst)
            is_xmas = bool(pkt.fin and getattr(pkt, "psh", False) and getattr(pkt, "urg", False))
            raw_flags = getattr(pkt, "raw_flags", 0)
            is_null = bool(raw_flags == 0 and not (pkt.syn or pkt.ack or pkt.rst or pkt.fin or getattr(pkt, "psh", False) or getattr(pkt, "urg", False)))

            if is_syn_fin:
                self.has_syn_fin = True
                self.invalid_flags_count += 1
            if is_syn_rst:
                self.has_syn_rst = True
                self.invalid_flags_count += 1
            if is_xmas:
                self.has_xmas_flags = True
                self.invalid_flags_count += 1
            if is_null:
                self.has_null_flags = True
                self.invalid_flags_count += 1

    @property
    def duration_s(self) -> float:
        return max(0.0, self.last_time - self.start_time)

    @property
    def duration_ms(self) -> float:
        return self.duration_s * 1000.0

    @property
    def packet_count(self) -> int:
        return len(self.packet_lengths)

    def to_features(self) -> dict[str, float]:
        """Compute the frozen 10-feature semantic contract (R10)."""
        dur_s = self.duration_s
        dur_s_eff = max(dur_s, 1e-6)
        dur_ms = dur_s * 1000.0

        lengths = np.asarray(self.packet_lengths, dtype=float)
        mean_len = float(np.mean(lengths)) if len(lengths) > 0 else 0.0
        std_len = float(np.std(lengths)) if len(lengths) > 1 else 0.0

        packets_per_s = float(len(lengths) / dur_s_eff)
        bytes_per_s = float(self.total_bytes / dur_s_eff)
        syn_ack = float(self.syn_count / max(self.ack_count, 1.0))

        return {
            "flow_duration_ms": float(dur_ms),
            "flow_packets_per_s": float(packets_per_s),
            "flow_bytes_per_s": float(bytes_per_s),
            "packet_length_mean": float(mean_len),
            "packet_length_std": float(std_len),
            "syn_count": float(self.syn_count),
            "ack_count": float(self.ack_count),
            "rst_count": float(self.rst_count),
            "fin_count": float(self.fin_count),
            "syn_ack_ratio": float(syn_ack),
        }

    def feature_vector(self) -> np.ndarray:
        """Return 1D numpy array ordered exactly by R10_FEATURES."""
        feats = self.to_features()
        return np.array([feats[f] for f in R10_FEATURES], dtype=np.float32)


def _is_stateless_packet_anomaly(pkt: PacketInfo, flow: Flow) -> bool:
    """Detect zero-FP RFC-violating packet anomalies eligible for Packet #1 fast-path."""
    if flow.invalid_flags_count > 0:
        return True
    src = (pkt.src_ip or "").strip()
    dst = (pkt.dst_ip or "").strip()
    if pkt.protocol == 6 and src in ("0.0.0.0", "255.255.255.255"):
        return True
    if src.startswith("127.") and dst and not dst.startswith("127."):
        return True
    return False


class FlowBuilder:
    """Manages active flows and yields completed flows (and optional live micro-window snapshots).

    When ``streaming_snapshots=False`` (default), enforces exact D-006 completion
    semantics (TCP FIN/RST or ``idle_timeout_s``).
    When ``streaming_snapshots=True`` (enterprise live streaming mode), additionally:
    1. Emits immediate Packet #1 fast-path snapshots for RFC-illegal/spoofed packets.
    2. Emits non-destructive mid-flow snapshots every ``snapshot_interval_s`` seconds or
       ``snapshot_packet_stride`` packets once the minimum-evidence gate is satisfied
       (preventing false alarms from 1-packet duration=0 rate spikes).
    3. Expires unanswered half-open probes after ``half_open_timeout_s`` instead of 120s.
    """

    def __init__(
        self,
        idle_timeout_s: float = 120.0,
        *,
        streaming_snapshots: bool = False,
        snapshot_interval_s: float = 1.0,
        snapshot_packet_stride: int = 20,
        min_packets_for_snapshot: int = 5,
        min_duration_ms_for_snapshot: float = 50.0,
        half_open_timeout_s: float | None = None,
    ) -> None:
        self.idle_timeout_s = idle_timeout_s
        self.streaming_snapshots = streaming_snapshots
        self.snapshot_interval_s = max(0.05, float(snapshot_interval_s))
        self.snapshot_packet_stride = max(2, int(snapshot_packet_stride))
        self.min_packets_for_snapshot = max(2, int(min_packets_for_snapshot))
        self.min_duration_ms_for_snapshot = max(0.0, float(min_duration_ms_for_snapshot))
        self.half_open_timeout_s = (
            float(half_open_timeout_s)
            if half_open_timeout_s is not None
            else (3.0 if streaming_snapshots else None)
        )
        self.active_flows: dict[FlowKey, Flow] = {}
        self._snapshot_state: dict[FlowKey, tuple[float, int, int, bool]] = {}
        self._recent_new_flows: OrderedDict[str, deque[float]] = OrderedDict()
        self._burst_flow_counts: dict[str, int] = {}
        self.burst_window_s: float = 2.0
        self.burst_flow_threshold: int = 15
        self.max_active_flows: int = 20000
        self.snapshots_emitted: int = 0
        self.fast_path_emitted: int = 0
        self._next_connection_id: int = 0

    def _effective_timeout(self, flow: Flow) -> float:
        if self.half_open_timeout_s is not None:
            if flow.key.protocol == 6 and flow.syn_count > 0 and flow.ack_count == 0:
                return min(self.idle_timeout_s, self.half_open_timeout_s)
            if flow.key.protocol == 17 and flow.packet_count == 1:
                return min(self.idle_timeout_s, self.half_open_timeout_s)
        return self.idle_timeout_s

    def process_packet(self, pkt: PacketInfo) -> list[Flow]:
        """Ingest a packet, expire timed-out flows, and return completed flows or live snapshots."""
        completed: list[Flow] = []

        # 1. Check expiration for existing flows
        expired_keys = []
        for key, flow in self.active_flows.items():
            if pkt.timestamp - flow.last_time > self._effective_timeout(flow):
                flow.is_closed = True
                flow.closed_reason = "TIMEOUT"
                completed.append(flow)
                expired_keys.append(key)

        for k in expired_keys:
            del self.active_flows[k]
            self._snapshot_state.pop(k, None)

        # 2. Accumulate packet into canonical bidirectional flow
        key, is_fwd = FlowKey.from_packet(pkt)
        is_new_flow = key not in self.active_flows
        if is_new_flow:
            # Guard against OOM during massive spoofed-port SYN floods
            if self.streaming_snapshots and len(self.active_flows) >= self.max_active_flows:
                oldest_key = next(iter(self.active_flows))
                del self.active_flows[oldest_key]
                self._snapshot_state.pop(oldest_key, None)
            self._next_connection_id += 1
            flow = Flow(
                key=key,
                start_time=pkt.timestamp,
                last_time=pkt.timestamp,
                connection_id=self._next_connection_id,
            )
            self.active_flows[key] = flow
        else:
            flow = self.active_flows[key]

        flow.add_packet(pkt, is_fwd)

        # Track per-source new-flow burst rate for <50ms multi-flow DDoS / port-scan fast-path
        burst_count = 0
        if self.streaming_snapshots and is_new_flow:
            src_ip = (pkt.src_ip or "").strip()
            if src_ip:
                q = self._recent_new_flows.get(src_ip)
                if q is None:
                    if len(self._recent_new_flows) >= 2000:
                        evicted_ip, _ = self._recent_new_flows.popitem(last=False)
                        self._burst_flow_counts.pop(evicted_ip, None)
                    q = deque(maxlen=500)
                    self._recent_new_flows[src_ip] = q
                else:
                    self._recent_new_flows.move_to_end(src_ip)
                cutoff_b = pkt.timestamp - self.burst_window_s
                while q and q[0] < cutoff_b:
                    q.popleft()
                q.append(pkt.timestamp)
                burst_count = len(q)

        # 3. Completed via TCP FIN/RST
        if flow.is_closed:
            if not flow.closed_reason:
                flow.closed_reason = "RST" if flow.rst_count > 0 else "FIN"
            completed.append(flow)
            del self.active_flows[key]
            self._snapshot_state.pop(key, None)
            return completed

        # 4. Enterprise Streaming Mode: Packet #1 Fast-Path, Multi-Flow Burst Fast-Path & Mid-Flow Snapshots
        if self.streaming_snapshots:
            last_snap_ts, last_snap_pkts, snap_seq, fp_sent = self._snapshot_state.get(
                key, (flow.start_time, 0, 0, False)
            )
            delta_pkts = flow.packet_count - last_snap_pkts
            delta_t = pkt.timestamp - last_snap_ts

            # 4a. Zero-FP Packet #1 Stateless Fast-Path (RFC-invalid TCP flags / spoofed IPs)
            if _is_stateless_packet_anomaly(pkt, flow) and (
                not fp_sent or delta_pkts >= self.snapshot_packet_stride
            ):
                new_seq = snap_seq + 1
                self._snapshot_state[key] = (pkt.timestamp, flow.packet_count, new_seq, True)
                self.fast_path_emitted += 1
                self.snapshots_emitted += 1
                completed.append(flow.snapshot(seq=new_seq, fast_path=True))
            elif is_new_flow and burst_count >= self.burst_flow_threshold:
                # 4b. Multi-Flow DDoS / Port-Scan Burst Fast-Path (<50ms detection on ephemeral-port floods!)
                src_ip = (pkt.src_ip or "").strip()
                if burst_count == self.burst_flow_threshold:
                    # Backfill unsnapshotted active flows from this bursting source so correlators immediately see them
                    backfilled = 0
                    for active_k, active_fl in list(self.active_flows.items()):
                        if active_k == key or backfilled >= 20:
                            continue
                        if active_fl.source_first_ip == src_ip and active_k not in self._snapshot_state:
                            self._snapshot_state[active_k] = (pkt.timestamp, active_fl.packet_count, 1, True)
                            self.fast_path_emitted += 1
                            self.snapshots_emitted += 1
                            completed.append(active_fl.snapshot(seq=1, fast_path=True))
                            backfilled += 1
                # Emit current burst flow immediately (throttle after 45 flows/2s so massive floods never stall CPU)
                seen_burst = self._burst_flow_counts.get(src_ip, 0) + 1
                self._burst_flow_counts[src_ip] = seen_burst
                if burst_count <= 45 or (seen_burst % 5 == 0):
                    new_seq = snap_seq + 1
                    self._snapshot_state[key] = (pkt.timestamp, flow.packet_count, new_seq, True)
                    self.fast_path_emitted += 1
                    self.snapshots_emitted += 1
                    completed.append(flow.snapshot(seq=new_seq, fast_path=True))
            else:
                # 4c. Mid-Flow Active Micro-Window with Minimum-Evidence Anti-False-Alarm Gate
                has_min_evidence = (
                    flow.packet_count >= self.min_packets_for_snapshot
                    and flow.duration_ms >= self.min_duration_ms_for_snapshot
                ) or (flow.packet_count >= self.snapshot_packet_stride)
                time_due = delta_t >= self.snapshot_interval_s and delta_pkts > 0
                stride_due = delta_pkts >= self.snapshot_packet_stride

                if has_min_evidence and (time_due or stride_due):
                    new_seq = snap_seq + 1
                    self._snapshot_state[key] = (pkt.timestamp, flow.packet_count, new_seq, fp_sent)
                    self.snapshots_emitted += 1
                    completed.append(flow.snapshot(seq=new_seq, fast_path=False))

        return completed

    def check_timeouts(self, now: float) -> list[Flow]:
        """Sweep and expire any idle or half-open flows using the given timestamp."""
        expired: list[Flow] = []
        expired_keys = []
        for key, flow in self.active_flows.items():
            if now - flow.last_time > self._effective_timeout(flow):
                flow.is_closed = True
                flow.closed_reason = "TIMEOUT"
                expired.append(flow)
                expired_keys.append(key)
        for k in expired_keys:
            del self.active_flows[k]
            self._snapshot_state.pop(k, None)
        return expired

    def flush_all(self) -> list[Flow]:
        """Flush all remaining active flows at the end of capture/replay."""
        flows = list(self.active_flows.values())
        self.active_flows.clear()
        self._snapshot_state.clear()
        self._recent_new_flows.clear()
        self._burst_flow_counts.clear()
        return flows

    def reset_state(self) -> None:
        """Reset all active flows, snapshot trackers, and flow/connection counters."""
        self.active_flows.clear()
        self._snapshot_state.clear()
        self._recent_new_flows.clear()
        self._burst_flow_counts.clear()
        self.snapshots_emitted = 0
        self.fast_path_emitted = 0
        self._next_connection_id = 0
