"""Enterprise 79-Column (78 Features + 1 Label) CICFlowMeter Feature Architecture.

Provides the complete, auditable 78-feature + 1-Label (79-column) extraction and
hierarchical rung progression (R4 -> R10 -> R15 -> R20 -> R30 -> R45 -> R60 -> R78)
strictly for CIC-IDS2017 and CSE-CIC-IDS2018.

Every feature is extracted from real raw CICFlowMeter columns (no synthetic proxies),
with documented mathematical formulas, unit conversions, and dataset column mappings.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

import numpy as np
import pandas as pd

from xrlids.features.definitions import R4_FEATURES, R10_FEATURES
from xrlids.utils.columns import canonicalize_column, canonicalize_frame


@dataclass(frozen=True)
class EnterpriseFeatureSpec:
    """Specification for a single feature in the 79-column enterprise schema."""

    index: int  # 1..78 (column 79 is Label)
    name: str
    rung: str
    category: str
    cic2017_col: str
    cse2018_col: str
    unit: str
    scale: float
    formula: str
    live_wire_feasible: bool
    description: str


# ---------------------------------------------------------------------------
# Hierarchical Rung Definitions (R4 -> R10 -> R15 -> R20 -> R30 -> R45 -> R60 -> R78)
# Column 79 is the ground-truth target column ('Label').
# ---------------------------------------------------------------------------

R15_ADDITIONS: tuple[str, ...] = (
    "flow_iat_mean_ms",
    "flow_iat_std_ms",
    "down_up_ratio",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
)

R20_ADDITIONS: tuple[str, ...] = (
    "flow_bytes_per_packet",
    "active_mean_ms",
    "idle_mean_ms",
    "subflow_fwd_bytes",
    "subflow_bwd_bytes",
)

R30_ADDITIONS: tuple[str, ...] = (
    "fwd_iat_mean_ms",
    "bwd_iat_mean_ms",
    "fwd_packets_per_s",
    "bwd_packets_per_s",
    "packet_length_min",
    "packet_length_max",
    "fwd_header_length",
    "bwd_header_length",
    "psh_count",
    "urg_count",
)

R45_ADDITIONS: tuple[str, ...] = (
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_std",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_std",
    "flow_iat_max_ms",
    "flow_iat_min_ms",
    "fwd_iat_total_ms",
    "fwd_iat_std_ms",
    "fwd_iat_max_ms",
)

R60_ADDITIONS: tuple[str, ...] = (
    "fwd_iat_min_ms",
    "bwd_iat_total_ms",
    "bwd_iat_std_ms",
    "bwd_iat_max_ms",
    "bwd_iat_min_ms",
    "packet_length_variance",
    "average_packet_size",
    "avg_fwd_segment_size",
    "avg_bwd_segment_size",
    "subflow_fwd_packets",
    "subflow_bwd_packets",
    "init_win_bytes_forward",
    "init_win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
)

R78_ADDITIONS: tuple[str, ...] = (
    "active_std_ms",
    "active_max_ms",
    "active_min_ms",
    "idle_std_ms",
    "idle_max_ms",
    "idle_min_ms",
    "fwd_psh_flags",
    "bwd_psh_flags",
    "fwd_urg_flags",
    "bwd_urg_flags",
    "cwe_flag_count",
    "ece_flag_count",
    "fwd_avg_bytes_bulk",
    "fwd_avg_packets_bulk",
    "fwd_avg_bulk_rate",
    "bwd_avg_bytes_bulk",
    "bwd_avg_packets_bulk",
    "bwd_avg_bulk_rate",
)

R15_FEATURES: tuple[str, ...] = tuple(list(R10_FEATURES) + list(R15_ADDITIONS))
R20_FEATURES: tuple[str, ...] = tuple(list(R15_FEATURES) + list(R20_ADDITIONS))
R30_FEATURES: tuple[str, ...] = tuple(list(R20_FEATURES) + list(R30_ADDITIONS))
R45_FEATURES: tuple[str, ...] = tuple(list(R30_FEATURES) + list(R45_ADDITIONS))
R60_FEATURES: tuple[str, ...] = tuple(list(R45_FEATURES) + list(R60_ADDITIONS))
R78_FEATURES: tuple[str, ...] = tuple(list(R60_FEATURES) + list(R78_ADDITIONS))
ENTERPRISE_78_FEATURES: tuple[str, ...] = R78_FEATURES

ENTERPRISE_RUNGS: dict[str, tuple[str, ...]] = {
    "R4": R4_FEATURES,
    "R10": R10_FEATURES,
    "R15": R15_FEATURES,
    "R20": R20_FEATURES,
    "R30": R30_FEATURES,
    "R45": R45_FEATURES,
    "R60": R60_FEATURES,
    "R78": R78_FEATURES,
}

# Complete 78-Feature Specification Catalog (+ Column 79 = Label)
ENTERPRISE_78_FEATURE_CATALOG: tuple[EnterpriseFeatureSpec, ...] = (
    # --- R4: Core Volume & Rate (Features 1-4) ---
    EnterpriseFeatureSpec(1, "flow_duration_ms", "R4", "Core Volume & Rate", "Flow Duration", "Flow Duration", "ms", 0.001, "Flow Duration (us) * 0.001", True, "Total bidirectional flow duration in milliseconds."),
    EnterpriseFeatureSpec(2, "flow_packets_per_s", "R4", "Core Volume & Rate", "Flow Packets/s", "Flow Pkts/s", "pkts/s", 1.0, "(TotFwdPkts + TotBwdPkts) / (FlowDuration_s)", True, "Bidirectional packet transmission rate per second."),
    EnterpriseFeatureSpec(3, "flow_bytes_per_s", "R4", "Core Volume & Rate", "Flow Bytes/s", "Flow Byts/s", "bytes/s", 1.0, "(TotFwdBytes + TotBwdBytes) / (FlowDuration_s)", True, "Bidirectional byte throughput per second."),
    EnterpriseFeatureSpec(4, "packet_length_mean", "R4", "Core Volume & Rate", "Packet Length Mean", "Pkt Len Mean", "bytes", 1.0, "mean(packet_lengths)", True, "Arithmetic mean of packet lengths across the flow."),
    # --- R10: Canonical Live Production Contract (Features 5-10) ---
    EnterpriseFeatureSpec(5, "packet_length_std", "R10", "TCP Flags & Dispersion", "Packet Length Std", "Pkt Len Std", "bytes", 1.0, "std(packet_lengths)", True, "Standard deviation of packet lengths across the flow."),
    EnterpriseFeatureSpec(6, "syn_count", "R10", "TCP Flags & Dispersion", "SYN Flag Count", "SYN Flag Cnt", "count", 1.0, "count(TCP.SYN == 1)", True, "Number of packets with TCP SYN flag set."),
    EnterpriseFeatureSpec(7, "ack_count", "R10", "TCP Flags & Dispersion", "ACK Flag Count", "ACK Flag Cnt", "count", 1.0, "count(TCP.ACK == 1)", True, "Number of packets with TCP ACK flag set."),
    EnterpriseFeatureSpec(8, "rst_count", "R10", "TCP Flags & Dispersion", "RST Flag Count", "RST Flag Cnt", "count", 1.0, "count(TCP.RST == 1)", True, "Number of packets with TCP RST flag set."),
    EnterpriseFeatureSpec(9, "fin_count", "R10", "TCP Flags & Dispersion", "FIN Flag Count", "FIN Flag Cnt", "count", 1.0, "count(TCP.FIN == 1)", True, "Number of packets with TCP FIN flag set."),
    EnterpriseFeatureSpec(10, "syn_ack_ratio", "R10", "TCP Flags & Dispersion", "Derived (SYN/ACK)", "Derived (SYN/ACK)", "ratio", 1.0, "syn_count / max(ack_count, 1)", True, "Ratio of SYN to ACK packets measuring half-open handshake asymmetry."),
    # --- R15: Directional Asymmetry & Inter-Arrival Timing (Features 11-15) ---
    EnterpriseFeatureSpec(11, "flow_iat_mean_ms", "R15", "Pacing & Directionality", "Flow IAT Mean", "Flow IAT Mean", "ms", 0.001, "Flow IAT Mean (us) * 0.001", True, "Mean inter-arrival time between consecutive packets in ms."),
    EnterpriseFeatureSpec(12, "flow_iat_std_ms", "R15", "Pacing & Directionality", "Flow IAT Std", "Flow IAT Std", "ms", 0.001, "Flow IAT Std (us) * 0.001", True, "Standard deviation of packet inter-arrival times in ms."),
    EnterpriseFeatureSpec(13, "down_up_ratio", "R15", "Pacing & Directionality", "Down/Up Ratio", "Down/Up Ratio", "ratio", 1.0, "TotBwdPkts / max(TotFwdPkts, 1)", True, "Ratio of backward to forward packet counts."),
    EnterpriseFeatureSpec(14, "fwd_packet_length_mean", "R15", "Pacing & Directionality", "Fwd Packet Length Mean", "Fwd Pkt Len Mean", "bytes", 1.0, "mean(fwd_packet_lengths)", True, "Mean packet size in forward (client-to-server) direction."),
    EnterpriseFeatureSpec(15, "bwd_packet_length_mean", "R15", "Pacing & Directionality", "Bwd Packet Length Mean", "Bwd Pkt Len Mean", "bytes", 1.0, "mean(bwd_packet_lengths)", True, "Mean packet size in backward (server-to-client) direction."),
    # --- R20: Subflow & Activity Windows (Features 16-20) ---
    EnterpriseFeatureSpec(16, "flow_bytes_per_packet", "R20", "Subflow & Activity", "Derived (Bytes/Pkt)", "Derived (Bytes/Pkt)", "bytes/pkt", 1.0, "(TotFwdBytes + TotBwdBytes) / max(TotPkts, 1)", True, "Mean payload bytes per packet across the flow."),
    EnterpriseFeatureSpec(17, "active_mean_ms", "R20", "Subflow & Activity", "Active Mean", "Active Mean", "ms", 0.001, "Active Mean (us) * 0.001", False, "Mean duration a flow was actively transmitting before going idle."),
    EnterpriseFeatureSpec(18, "idle_mean_ms", "R20", "Subflow & Activity", "Idle Mean", "Idle Mean", "ms", 0.001, "Idle Mean (us) * 0.001", False, "Mean duration a flow remained idle before resuming activity."),
    EnterpriseFeatureSpec(19, "subflow_fwd_bytes", "R20", "Subflow & Activity", "Subflow Fwd Bytes", "Subflow Fwd Byts", "bytes", 1.0, "Subflow Fwd Bytes", False, "Average number of bytes in a forward subflow."),
    EnterpriseFeatureSpec(20, "subflow_bwd_bytes", "R20", "Subflow & Activity", "Subflow Bwd Bytes", "Subflow Bwd Byts", "bytes", 1.0, "Subflow Bwd Bytes", False, "Average number of bytes in a backward subflow."),
    # --- R30: Extended Layer-4 Directional Rates, Headers & Flags (Features 21-30) ---
    EnterpriseFeatureSpec(21, "fwd_iat_mean_ms", "R30", "Extended L4 Protocol", "Fwd IAT Mean", "Fwd IAT Mean", "ms", 0.001, "Fwd IAT Mean (us) * 0.001", True, "Mean inter-arrival time between forward packets in ms."),
    EnterpriseFeatureSpec(22, "bwd_iat_mean_ms", "R30", "Extended L4 Protocol", "Bwd IAT Mean", "Bwd IAT Mean", "ms", 0.001, "Bwd IAT Mean (us) * 0.001", True, "Mean inter-arrival time between backward packets in ms."),
    EnterpriseFeatureSpec(23, "fwd_packets_per_s", "R30", "Extended L4 Protocol", "Fwd Packets/s", "Fwd Pkts/s", "pkts/s", 1.0, "Fwd Packets/s", True, "Forward packet transmission rate per second."),
    EnterpriseFeatureSpec(24, "bwd_packets_per_s", "R30", "Extended L4 Protocol", "Bwd Packets/s", "Bwd Pkts/s", "pkts/s", 1.0, "Bwd Packets/s", True, "Backward packet transmission rate per second."),
    EnterpriseFeatureSpec(25, "packet_length_min", "R30", "Extended L4 Protocol", "Min Packet Length", "Pkt Len Min", "bytes", 1.0, "min(packet_lengths)", True, "Minimum packet length observed in the flow."),
    EnterpriseFeatureSpec(26, "packet_length_max", "R30", "Extended L4 Protocol", "Max Packet Length", "Pkt Len Max", "bytes", 1.0, "max(packet_lengths)", True, "Maximum packet length observed in the flow."),
    EnterpriseFeatureSpec(27, "fwd_header_length", "R30", "Extended L4 Protocol", "Fwd Header Length", "Fwd Header Len", "bytes", 1.0, "sum(fwd_header_bytes)", True, "Total bytes used for transport/network headers in forward direction."),
    EnterpriseFeatureSpec(28, "bwd_header_length", "R30", "Extended L4 Protocol", "Bwd Header Length", "Bwd Header Len", "bytes", 1.0, "sum(bwd_header_bytes)", True, "Total bytes used for transport/network headers in backward direction."),
    EnterpriseFeatureSpec(29, "psh_count", "R30", "Extended L4 Protocol", "PSH Flag Count", "PSH Flag Cnt", "count", 1.0, "count(TCP.PSH == 1)", True, "Number of packets with TCP PUSH flag set."),
    EnterpriseFeatureSpec(30, "urg_count", "R30", "Extended L4 Protocol", "URG Flag Count", "URG Flag Cnt", "count", 1.0, "count(TCP.URG == 1)", True, "Number of packets with TCP URGENT flag set."),
    # --- R45: Directional Volume, Packet Size Extremes & IAT Bounds (Features 31-45) ---
    EnterpriseFeatureSpec(31, "total_fwd_packets", "R45", "Directional Volume & IAT Bounds", "Total Fwd Packets", "Tot Fwd Pkts", "packets", 1.0, "Total Fwd Packets", True, "Total packets transmitted in the forward direction."),
    EnterpriseFeatureSpec(32, "total_bwd_packets", "R45", "Directional Volume & IAT Bounds", "Total Backward Packets", "Tot Bwd Pkts", "packets", 1.0, "Total Backward Packets", True, "Total packets transmitted in the backward direction."),
    EnterpriseFeatureSpec(33, "total_fwd_bytes", "R45", "Directional Volume & IAT Bounds", "Total Length of Fwd Packets", "TotLen Fwd Pkts", "bytes", 1.0, "Total Length of Fwd Packets", True, "Total byte length of forward packets."),
    EnterpriseFeatureSpec(34, "total_bwd_bytes", "R45", "Directional Volume & IAT Bounds", "Total Length of Bwd Packets", "TotLen Bwd Pkts", "bytes", 1.0, "Total Length of Bwd Packets", True, "Total byte length of backward packets."),
    EnterpriseFeatureSpec(35, "fwd_packet_length_max", "R45", "Directional Volume & IAT Bounds", "Fwd Packet Length Max", "Fwd Pkt Len Max", "bytes", 1.0, "max(fwd_packet_lengths)", True, "Maximum packet size in forward direction."),
    EnterpriseFeatureSpec(36, "fwd_packet_length_min", "R45", "Directional Volume & IAT Bounds", "Fwd Packet Length Min", "Fwd Pkt Len Min", "bytes", 1.0, "min(fwd_packet_lengths)", True, "Minimum packet size in forward direction."),
    EnterpriseFeatureSpec(37, "fwd_packet_length_std", "R45", "Directional Volume & IAT Bounds", "Fwd Packet Length Std", "Fwd Pkt Len Std", "bytes", 1.0, "std(fwd_packet_lengths)", True, "Standard deviation of packet size in forward direction."),
    EnterpriseFeatureSpec(38, "bwd_packet_length_max", "R45", "Directional Volume & IAT Bounds", "Bwd Packet Length Max", "Bwd Pkt Len Max", "bytes", 1.0, "max(bwd_packet_lengths)", True, "Maximum packet size in backward direction."),
    EnterpriseFeatureSpec(39, "bwd_packet_length_min", "R45", "Directional Volume & IAT Bounds", "Bwd Packet Length Min", "Bwd Pkt Len Min", "bytes", 1.0, "min(bwd_packet_lengths)", True, "Minimum packet size in backward direction."),
    EnterpriseFeatureSpec(40, "bwd_packet_length_std", "R45", "Directional Volume & IAT Bounds", "Bwd Packet Length Std", "Bwd Pkt Len Std", "bytes", 1.0, "std(bwd_packet_lengths)", True, "Standard deviation of packet size in backward direction."),
    EnterpriseFeatureSpec(41, "flow_iat_max_ms", "R45", "Directional Volume & IAT Bounds", "Flow IAT Max", "Flow IAT Max", "ms", 0.001, "Flow IAT Max (us) * 0.001", True, "Maximum inter-arrival time between two packets in the flow (ms)."),
    EnterpriseFeatureSpec(42, "flow_iat_min_ms", "R45", "Directional Volume & IAT Bounds", "Flow IAT Min", "Flow IAT Min", "ms", 0.001, "Flow IAT Min (us) * 0.001", True, "Minimum inter-arrival time between two packets in the flow (ms)."),
    EnterpriseFeatureSpec(43, "fwd_iat_total_ms", "R45", "Directional Volume & IAT Bounds", "Fwd IAT Total", "Fwd IAT Tot", "ms", 0.001, "Fwd IAT Total (us) * 0.001", True, "Total time between two packets sent in the forward direction (ms)."),
    EnterpriseFeatureSpec(44, "fwd_iat_std_ms", "R45", "Directional Volume & IAT Bounds", "Fwd IAT Std", "Fwd IAT Std", "ms", 0.001, "Fwd IAT Std (us) * 0.001", True, "Standard deviation time between two packets sent in forward direction (ms)."),
    EnterpriseFeatureSpec(45, "fwd_iat_max_ms", "R45", "Directional Volume & IAT Bounds", "Fwd IAT Max", "Fwd IAT Max", "ms", 0.001, "Fwd IAT Max (us) * 0.001", True, "Maximum time between two packets sent in forward direction (ms)."),
    # --- R60: Backward IAT, Segment Sizes, TCP Windows & Subflow Counts (Features 46-60) ---
    EnterpriseFeatureSpec(46, "fwd_iat_min_ms", "R60", "TCP Windows, Segments & Bwd IAT", "Fwd IAT Min", "Fwd IAT Min", "ms", 0.001, "Fwd IAT Min (us) * 0.001", True, "Minimum time between two packets sent in forward direction (ms)."),
    EnterpriseFeatureSpec(47, "bwd_iat_total_ms", "R60", "TCP Windows, Segments & Bwd IAT", "Bwd IAT Total", "Bwd IAT Tot", "ms", 0.001, "Bwd IAT Total (us) * 0.001", True, "Total time between two packets sent in backward direction (ms)."),
    EnterpriseFeatureSpec(48, "bwd_iat_std_ms", "R60", "TCP Windows, Segments & Bwd IAT", "Bwd IAT Std", "Bwd IAT Std", "ms", 0.001, "Bwd IAT Std (us) * 0.001", True, "Standard deviation time between two packets sent in backward direction (ms)."),
    EnterpriseFeatureSpec(49, "bwd_iat_max_ms", "R60", "TCP Windows, Segments & Bwd IAT", "Bwd IAT Max", "Bwd IAT Max", "ms", 0.001, "Bwd IAT Max (us) * 0.001", True, "Maximum time between two packets sent in backward direction (ms)."),
    EnterpriseFeatureSpec(50, "bwd_iat_min_ms", "R60", "TCP Windows, Segments & Bwd IAT", "Bwd IAT Min", "Bwd IAT Min", "ms", 0.001, "Bwd IAT Min (us) * 0.001", True, "Minimum time between two packets sent in backward direction (ms)."),
    EnterpriseFeatureSpec(51, "packet_length_variance", "R60", "TCP Windows, Segments & Bwd IAT", "Packet Length Variance", "Pkt Len Var", "bytes^2", 1.0, "var(packet_lengths)", True, "Variance of packet length across the flow."),
    EnterpriseFeatureSpec(52, "average_packet_size", "R60", "TCP Windows, Segments & Bwd IAT", "Average Packet Size", "Pkt Size Avg", "bytes", 1.0, "Average Packet Size", True, "Average packet size reported by CICFlowMeter."),
    EnterpriseFeatureSpec(53, "avg_fwd_segment_size", "R60", "TCP Windows, Segments & Bwd IAT", "Avg Fwd Segment Size", "Fwd Seg Size Avg", "bytes", 1.0, "Avg Fwd Segment Size", True, "Average segment size observed in the forward direction."),
    EnterpriseFeatureSpec(54, "avg_bwd_segment_size", "R60", "TCP Windows, Segments & Bwd IAT", "Avg Bwd Segment Size", "Bwd Seg Size Avg", "bytes", 1.0, "Avg Bwd Segment Size", True, "Average segment size observed in the backward direction."),
    EnterpriseFeatureSpec(55, "subflow_fwd_packets", "R60", "TCP Windows, Segments & Bwd IAT", "Subflow Fwd Packets", "Subflow Fwd Pkts", "packets", 1.0, "Subflow Fwd Packets", False, "Average number of packets in a forward subflow."),
    EnterpriseFeatureSpec(56, "subflow_bwd_packets", "R60", "TCP Windows, Segments & Bwd IAT", "Subflow Bwd Packets", "Subflow Bwd Pkts", "packets", 1.0, "Subflow Bwd Packets", False, "Average number of packets in a backward subflow."),
    EnterpriseFeatureSpec(57, "init_win_bytes_forward", "R60", "TCP Windows, Segments & Bwd IAT", "Init_Win_bytes_forward", "Init Fwd Win Byts", "bytes", 1.0, "Init_Win_bytes_forward", True, "Total number of bytes sent in initial TCP window in the forward direction."),
    EnterpriseFeatureSpec(58, "init_win_bytes_backward", "R60", "TCP Windows, Segments & Bwd IAT", "Init_Win_bytes_backward", "Init Bwd Win Byts", "bytes", 1.0, "Init_Win_bytes_backward", True, "Total number of bytes sent in initial TCP window in the backward direction."),
    EnterpriseFeatureSpec(59, "act_data_pkt_fwd", "R60", "TCP Windows, Segments & Bwd IAT", "act_data_pkt_fwd", "Fwd Act Data Pkts", "packets", 1.0, "act_data_pkt_fwd", True, "Count of packets with at least 1 byte of TCP data payload in forward direction."),
    EnterpriseFeatureSpec(60, "min_seg_size_forward", "R60", "TCP Windows, Segments & Bwd IAT", "min_seg_size_forward", "Fwd Seg Size Min", "bytes", 1.0, "min_seg_size_forward", True, "Minimum segment size observed in the forward direction."),
    # --- R78: Full 79-Column Enterprise Schema (Features 61-78 + Column 79 = Label) ---
    EnterpriseFeatureSpec(61, "active_std_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Active Std", "Active Std", "ms", 0.001, "Active Std (us) * 0.001", False, "Standard deviation time a flow was active before becoming idle (ms)."),
    EnterpriseFeatureSpec(62, "active_max_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Active Max", "Active Max", "ms", 0.001, "Active Max (us) * 0.001", False, "Maximum time a flow was active before becoming idle (ms)."),
    EnterpriseFeatureSpec(63, "active_min_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Active Min", "Active Min", "ms", 0.001, "Active Min (us) * 0.001", False, "Minimum time a flow was active before becoming idle (ms)."),
    EnterpriseFeatureSpec(64, "idle_std_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Idle Std", "Idle Std", "ms", 0.001, "Idle Std (us) * 0.001", False, "Standard deviation time a flow was idle before becoming active (ms)."),
    EnterpriseFeatureSpec(65, "idle_max_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Idle Max", "Idle Max", "ms", 0.001, "Idle Max (us) * 0.001", False, "Maximum time a flow was idle before becoming active (ms)."),
    EnterpriseFeatureSpec(66, "idle_min_ms", "R78", "Active/Idle, Aux Flags & Bulk", "Idle Min", "Idle Min", "ms", 0.001, "Idle Min (us) * 0.001", False, "Minimum time a flow was idle before becoming active (ms)."),
    EnterpriseFeatureSpec(67, "fwd_psh_flags", "R78", "Active/Idle, Aux Flags & Bulk", "Fwd PSH Flags", "Fwd PSH Flags", "count", 1.0, "Fwd PSH Flags", True, "Number of times PSH flag was set in packets travelling in forward direction."),
    EnterpriseFeatureSpec(68, "bwd_psh_flags", "R78", "Active/Idle, Aux Flags & Bulk", "Bwd PSH Flags", "Bwd PSH Flags", "count", 1.0, "Bwd PSH Flags", True, "Number of times PSH flag was set in packets travelling in backward direction."),
    EnterpriseFeatureSpec(69, "fwd_urg_flags", "R78", "Active/Idle, Aux Flags & Bulk", "Fwd URG Flags", "Fwd URG Flags", "count", 1.0, "Fwd URG Flags", True, "Number of times URG flag was set in packets travelling in forward direction."),
    EnterpriseFeatureSpec(70, "bwd_urg_flags", "R78", "Active/Idle, Aux Flags & Bulk", "Bwd URG Flags", "Bwd URG Flags", "count", 1.0, "Bwd URG Flags", True, "Number of times URG flag was set in packets travelling in backward direction."),
    EnterpriseFeatureSpec(71, "cwe_flag_count", "R78", "Active/Idle, Aux Flags & Bulk", "CWE Flag Count", "CWE Flag Count", "count", 1.0, "CWE Flag Count", True, "Number of packets with Congestion Window Reduced (CWE/CWR) flag set."),
    EnterpriseFeatureSpec(72, "ece_flag_count", "R78", "Active/Idle, Aux Flags & Bulk", "ECE Flag Count", "ECE Flag Cnt", "count", 1.0, "ECE Flag Count", True, "Number of packets with Explicit Congestion Notification Echo (ECE) flag set."),
    EnterpriseFeatureSpec(73, "fwd_avg_bytes_bulk", "R78", "Active/Idle, Aux Flags & Bulk", "Fwd Avg Bytes/Bulk", "Fwd Byts/b Avg", "bytes/bulk", 1.0, "Fwd Avg Bytes/Bulk", False, "Average number of bytes bulk rate in the forward direction."),
    EnterpriseFeatureSpec(74, "fwd_avg_packets_bulk", "R78", "Active/Idle, Aux Flags & Bulk", "Fwd Avg Packets/Bulk", "Fwd Pkts/b Avg", "pkts/bulk", 1.0, "Fwd Avg Packets/Bulk", False, "Average number of packets bulk rate in the forward direction."),
    EnterpriseFeatureSpec(75, "fwd_avg_bulk_rate", "R78", "Active/Idle, Aux Flags & Bulk", "Fwd Avg Bulk Rate", "Fwd Blk Rate Avg", "bytes/s", 1.0, "Fwd Avg Bulk Rate", False, "Average number of bulk rate in the forward direction."),
    EnterpriseFeatureSpec(76, "bwd_avg_bytes_bulk", "R78", "Active/Idle, Aux Flags & Bulk", "Bwd Avg Bytes/Bulk", "Bwd Byts/b Avg", "bytes/bulk", 1.0, "Bwd Avg Bytes/Bulk", False, "Average number of bytes bulk rate in the backward direction."),
    EnterpriseFeatureSpec(77, "bwd_avg_packets_bulk", "R78", "Active/Idle, Aux Flags & Bulk", "Bwd Avg Packets/Bulk", "Bwd Pkts/b Avg", "pkts/bulk", 1.0, "Bwd Avg Packets/Bulk", False, "Average number of packets bulk rate in the backward direction."),
    EnterpriseFeatureSpec(78, "bwd_avg_bulk_rate", "R78", "Active/Idle, Aux Flags & Bulk", "Bwd Avg Bulk Rate", "Bwd Blk Rate Avg", "bytes/s", 1.0, "Bwd Avg Bulk Rate", False, "Average number of bulk rate in the backward direction."),
)

FEATURE_SPEC_BY_NAME: dict[str, EnterpriseFeatureSpec] = {
    spec.name: spec for spec in ENTERPRISE_78_FEATURE_CATALOG
}


def _safe_rate_series(numerator: pd.Series, denominator: pd.Series) -> pd.Series:
    """Compute numerator / denominator safely (0/0 -> 0.0, x/0 -> NaN)."""
    out = pd.Series(np.nan, index=numerator.index, dtype=float)
    ok = denominator > 0
    out.loc[ok] = numerator.loc[ok] / denominator.loc[ok]
    both_zero = (~ok) & (numerator == 0)
    out.loc[both_zero] = 0.0
    return out


def extract_enterprise_features(
    raw_frame: pd.DataFrame,
    dataset: str,
    feature_names: Sequence[str] | None = None,
) -> pd.DataFrame:
    """Extract real 78-feature (or subset rung) matrix from raw CIC-IDS2017 or CSE-CIC-IDS2018 frame.

    Strictly forbids UNSW-NB15 or synthetic column approximations.
    """
    if dataset not in ("cicids2017", "cse_cic_ids2018"):
        raise ValueError(
            f"Enterprise 79-column pipeline supports ONLY 'cicids2017' and 'cse_cic_ids2018' "
            f"(got '{dataset}'). UNSW-NB15 is excluded by architectural policy."
        )

    target_features = list(feature_names) if feature_names is not None else list(R78_FEATURES)
    canon = canonicalize_frame(raw_frame)

    def _col(spec_name: str) -> pd.Series:
        spec = FEATURE_SPEC_BY_NAME[spec_name]
        raw_col = spec.cic2017_col if dataset == "cicids2017" else spec.cse2018_col
        c_col = canonicalize_column(raw_col)
        if c_col not in canon.columns:
            raise KeyError(
                f"Required raw column '{c_col}' (for feature '{spec_name}') missing in {dataset}. "
                f"Available: {list(canon.columns)}"
            )
        s = pd.to_numeric(canon[c_col], errors="coerce").astype(float)
        if spec.scale != 1.0:
            s = s * spec.scale
        return s

    # Pre-extract core building blocks needed for derived rates/ratios
    dur_s = _col("flow_duration_ms") / 1000.0
    tot_fwd_pkts = _col("total_fwd_packets")
    tot_bwd_pkts = _col("total_bwd_packets")
    tot_fwd_bytes = _col("total_fwd_bytes")
    tot_bwd_bytes = _col("total_bwd_bytes")
    tot_pkts = tot_fwd_pkts + tot_bwd_pkts
    tot_bytes = tot_fwd_bytes + tot_bwd_bytes

    out_cols: dict[str, pd.Series] = {}
    for fname in target_features:
        if fname == "flow_packets_per_s":
            # Recomputed from source quantities to avoid vendor Infinity strings
            out_cols[fname] = _safe_rate_series(tot_pkts, dur_s)
        elif fname == "flow_bytes_per_s":
            out_cols[fname] = _safe_rate_series(tot_bytes, dur_s)
        elif fname == "syn_ack_ratio":
            syn = _col("syn_count")
            ack = _col("ack_count")
            out_cols[fname] = syn / ack.clip(lower=1.0)
        elif fname == "down_up_ratio":
            out_cols[fname] = tot_bwd_pkts / tot_fwd_pkts.clip(lower=1.0)
        elif fname == "flow_bytes_per_packet":
            out_cols[fname] = tot_bytes / tot_pkts.clip(lower=1.0)
        elif fname == "fwd_packets_per_s":
            # Fallback to safe recomputation if vendor column is Inf
            raw_s = _col(fname)
            recomp = _safe_rate_series(tot_fwd_pkts, dur_s)
            out_cols[fname] = raw_s.where(np.isfinite(raw_s), recomp)
        elif fname == "bwd_packets_per_s":
            raw_s = _col(fname)
            recomp = _safe_rate_series(tot_bwd_pkts, dur_s)
            out_cols[fname] = raw_s.where(np.isfinite(raw_s), recomp)
        else:
            out_cols[fname] = _col(fname)

    return pd.DataFrame(out_cols, index=raw_frame.index).astype(np.float32)
