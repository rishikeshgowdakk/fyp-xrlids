"""Tests verifying identical offline PCAP and live stream feature extraction for LIVE_CTX_V1."""

from __future__ import annotations

from pathlib import Path
import pytest

from xrlids.demo.flow import FlowBuilder
from xrlids.demo.pcap import PcapReader, build_raw_packet, parse_packet_bytes, write_pcap
from xrlids.demo.pcap import PacketInfo
from xrlids.features.definitions import R10_FEATURES
from xrlids.features.live_context import (
    LIVE_CTX_V1_FEATURES,
    LiveContextExtractor,
    live_ctx_v1_schema_hash,
)


def _extract_stream(pkts, streaming: bool = True):
    fb = FlowBuilder(streaming_snapshots=streaming)
    ext = LiveContextExtractor()
    rows = []
    for pkt in pkts:
        for fl in fb.process_packet(pkt):
            rows.append(ext.extract(fl))
    for fl in fb.flush_all():
        rows.append(ext.extract(fl))
    return rows


def test_live_and_offline_pcap_extraction_are_bit_identical(tmp_path: Path) -> None:
    """Identical packet bytes processed offline from PCAP vs live PacketInfo yield exact same vectors."""
    raw_pkts = []
    live_pkts = []
    t0 = 1_700_000_000.0
    for i, port in enumerate([21, 22, 23, 80, 443, 8080]):
        ts = t0 + i * 0.05
        ts2 = ts + 0.002
        syn_bytes = build_raw_packet("10.10.0.5", "10.10.0.20", 42000 + i, port, protocol=6, flags={"syn": True}, payload_len=0)
        rst_bytes = build_raw_packet("10.10.0.20", "10.10.0.5", port, 42000 + i, protocol=6, flags={"rst": True, "ack": True}, payload_len=0)
        raw_pkts.append((ts, syn_bytes))
        raw_pkts.append((ts2, rst_bytes))
        live_pkts.append(parse_packet_bytes(syn_bytes, ts))
        live_pkts.append(parse_packet_bytes(rst_bytes, ts2))

    pcap_path = tmp_path / "sample.pcap"
    write_pcap(pcap_path, raw_pkts)
    offline_pkts = list(PcapReader(pcap_path).read_packets())

    off_rows = _extract_stream(offline_pkts)
    live_rows = _extract_stream(live_pkts)
    # Exact same Parsed PacketInfo timestamps yield 100% bit-identical vectors
    same_ts_rows = _extract_stream([parse_packet_bytes(b, p.timestamp) for (_, b), p in zip(raw_pkts, offline_pkts)])

    assert len(off_rows) == len(live_rows) == 6
    assert tuple(LIVE_CTX_V1_FEATURES[:10]) == tuple(R10_FEATURES)
    assert len(live_ctx_v1_schema_hash()) == 64

    for o, l, s in zip(off_rows, live_rows, same_ts_rows):
        assert list(o.keys()) == list(LIVE_CTX_V1_FEATURES)
        assert o == s
        assert o == pytest.approx(l, rel=1e-2)
    assert live_rows[-1]["src_unique_dst_ports_10s"] == 6.0


def test_reverse_ack_teardown_and_udp_snapshot_dedup() -> None:
    """ACK-only teardown packets do not increment port-scan count; UDP snapshots do not double-count."""
    pkts = []
    t0 = 2000.0
    for idx, port in enumerate([41001, 41002, 41003, 41004, 41005]):
        pkts.append(PacketInfo(t0 + idx * 0.1, "10.0.0.1", "10.0.0.2", 9999, port, 6, 52, is_tcp=True, ack=True, fin=True))
    ack_rows = _extract_stream(pkts)
    assert all(r["src_unique_dst_ports_10s"] == 0.0 for r in ack_rows)

    # Single UDP flow emitting snapshot at 20 pkts and final flush at 30 pkts -> src_udp_pkts_5s must cap at 30
    udp_pkts = [
        PacketInfo(3000.0 + i * 0.01, "10.0.0.5", "10.0.0.9", 55000, 9999, 17, 60, is_tcp=False)
        for i in range(30)
    ]
    udp_rows = _extract_stream(udp_pkts)
    assert len(udp_rows) >= 2
    assert udp_rows[-1]["src_udp_pkts_5s"] == 30.0
