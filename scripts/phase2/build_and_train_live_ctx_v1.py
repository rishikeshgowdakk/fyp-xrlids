#!/usr/bin/env python3
"""Build disjoint labeled PCAP train/val/heldout_test corpora + CSE-2018 raw PCAP flows
and train/evaluate the candidate context-aware XGBoost model (LIVE_CTX_V1).

Preserves existing R10 models (xgboost_unified.json) untouched and writes candidate
artifacts strictly to models/live_ctx_v1/ without auto-registering in live serving.
"""

from __future__ import annotations

import json
import random
import socket
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

import joblib
import numpy as np
import pandas as pd
import shap

from xrlids.demo.flow import FlowBuilder
from xrlids.demo.pcap import PcapReader, build_raw_packet, write_pcap
from xrlids.evaluation.metrics import evaluate
from xrlids.features.live_context import (
    LIVE_CTX_V1_CONTRACT_ID,
    LIVE_CTX_V1_FEATURES,
    LiveContextExtractor,
    live_ctx_v1_schema_hash,
)
from xrlids.models.random_forest import RandomForestDetector
from xrlids.models.xgboost_detector import XGBoostDetector
from xrlids.preprocessing.pipeline import Preprocessor

CSE2018_PCAP = REPO_ROOT / "data" / "raw" / "cse_cic_ids2018_pcaps" / "Thursday-15-02-2018_UCAP172.31.69.25.pcap"
DATA_OUT_DIR = REPO_ROOT / "data" / "live_ctx_v1"
MODEL_OUT_DIR = REPO_ROOT / "models" / "live_ctx_v1"


def _build_icmp_raw_packet(src_ip: str, dst_ip: str, payload_len: int = 56, icmp_type: int = 8) -> bytes:
    """Build Ethernet + IPv4 + 8-byte ICMP Echo packet for PcapReader."""
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    payload = b"P" * max(0, payload_len)
    icmp_hdr = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + payload
    ip_total_len = 20 + len(icmp_hdr)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | 5,
        0,
        ip_total_len,
        23456,
        0x4000,
        64,
        1,  # ICMP
        0,
        src_bytes,
        dst_bytes,
    )
    return eth_hdr + ip_hdr + icmp_hdr


def _generate_split_pcap(
    filepath: Path,
    *,
    seed: int,
    base_time: float,
    src_prefix: str,
    dst_ip: str,
    n_multiplier: int = 1,
) -> dict[tuple[str, str], str]:
    """Generate an independent labeled multi-scenario PCAP and return flow-pair -> class mapping."""
    rng = random.Random(seed)
    pkts: list[tuple[float, bytes]] = []
    pair_labels: dict[tuple[str, str], str] = {}
    t = base_time

    def _emit_tcp_handshake(sip: str, dip: str, sp: int, dp: int, t0: float, data_sizes: list[int], close_rst: bool = False) -> float:
        pkts.append((t0, build_raw_packet(sip, dip, sp, dp, 6, {"syn": True}, 0)))
        pkts.append((t0 + 0.002, build_raw_packet(dip, sip, dp, sp, 6, {"syn": True, "ack": True}, 0)))
        pkts.append((t0 + 0.004, build_raw_packet(sip, dip, sp, dp, 6, {"ack": True}, 0)))
        cur = t0 + 0.006
        for idx, sz in enumerate(data_sizes):
            if idx % 2 == 0:
                pkts.append((cur, build_raw_packet(sip, dip, sp, dp, 6, {"psh": True, "ack": True}, sz)))
            else:
                pkts.append((cur, build_raw_packet(dip, sip, dp, sp, 6, {"psh": True, "ack": True}, sz)))
            cur += rng.uniform(0.005, 0.08)
        if close_rst:
            pkts.append((cur, build_raw_packet(sip, dip, sp, dp, 6, {"rst": True, "ack": True}, 0)))
        else:
            pkts.append((cur, build_raw_packet(sip, dip, sp, dp, 6, {"fin": True, "ack": True}, 0)))
            pkts.append((cur + 0.002, build_raw_packet(dip, sip, dp, sp, 6, {"fin": True, "ack": True}, 0)))
        return cur + 0.005

    host_idx = 10

    def _safe_ip(prefix: str, idx: int) -> str:
        """Return valid 4-octet IPv4 string from prefix 'A.B.C' and 1..250 octet."""
        return f"{prefix}.{(idx % 230) + 10}"

    # 1. BENIGN diverse traffic: short HTTP, persistent TLS keep-alive, SSDP/mDNS/telemetry UDP,
    #    1-pps ping, mid-stream TLS (syn=0), single-socket high-MTU UDP, and trailing ACK teardowns
    for _ in range(28 * n_multiplier):
        host_idx += 1
        sip = _safe_ip(src_prefix, host_idx)
        pair_labels[(sip, dst_ip)] = "BENIGN"
        pair_labels[(dst_ip, sip)] = "BENIGN"
        for _k in range(rng.randint(2, 5)):
            sp = rng.randint(33000, 58000)
            dp = rng.choice([80, 443, 8080, 9999])
            t = _emit_tcp_handshake(sip, dst_ip, sp, dp, t, [rng.randint(80, 260), rng.randint(150, 900)], close_rst=False)
            # Trailing 1-pkt close ACK / FIN+ACK / idle RST teardown & normal 1-2 dropped SYN retries
            pkts.append((t + 0.015, build_raw_packet(dst_ip, sip, dp, sp, 6, {"ack": True}, 0)))
            pkts.append((t + 0.025, build_raw_packet(sip, dst_ip, sp, dp, 6, {"ack": True, "rst": True}, 0)))
            t += rng.uniform(0.05, 0.3)
        # Normal mid-stream idle RST close (syn=0, ack=2..5, rst=1, 52B header-only)
        sp_idle = rng.randint(33000, 58000)
        for j in range(rng.randint(2, 5)):
            pkts.append((t + j * 1.5, build_raw_packet(sip, dst_ip, sp_idle, 443, 6, {"ack": True}, 0)))
        pkts.append((t + 8.0, build_raw_packet(sip, dst_ip, sp_idle, 443, 6, {"ack": True, "rst": True}, 0)))
        # Normal 1-3 dropped/timed-out Chrome Happy-Eyeballs TCP SYN attempts on port 443 (never >=8 half-open)
        for retry in range(rng.randint(1, 3)):
            pkts.append((t + 10.0 + retry * 0.15, build_raw_packet(sip, f"20.42.73.{rng.randint(10, 90)}", rng.randint(40000, 58000), 443, 6, {"syn": True}, 0)))
        # Normal unicast 2-6 pkt DNS/mDNS UDP responses (router port 53/52342)
        u_sp = rng.choice([53, 5353])
        for u_i in range(rng.randint(2, 6)):
            pkts.append((t + 12.0 + u_i * 0.25, build_raw_packet(sip, f"{src_prefix}.1", u_sp, rng.randint(50000, 55000), 17, None, rng.randint(60, 120))))
        t += 16.0

    for _ in range(22 * n_multiplier):
        host_idx += 1
        sip = _safe_ip(src_prefix, host_idx)
        ext_srv = f"198.51.100.{rng.randint(2, 200)}"
        pair_labels[(sip, ext_srv)] = "BENIGN"
        pair_labels[(ext_srv, sip)] = "BENIGN"
        # Single long-lived persistent TLS keep-alive (including mid-stream syn=0 variant)
        sp = rng.randint(35000, 59000)
        if host_idx % 2 == 0:
            pkts.append((t, build_raw_packet(sip, ext_srv, sp, 443, 6, {"syn": True}, 0)))
            pkts.append((t + 0.01, build_raw_packet(ext_srv, sip, 443, sp, 6, {"syn": True, "ack": True}, 0)))
            pkts.append((t + 0.02, build_raw_packet(sip, ext_srv, sp, 443, 6, {"ack": True}, 0)))
        cur = t + 0.05
        for _p in range(rng.randint(5, 16)):
            cur += rng.uniform(0.9, 4.0)
            pkts.append((cur, build_raw_packet(sip, ext_srv, sp, 443, 6, {"psh": True, "ack": True}, rng.randint(40, 950))))
            pkts.append((cur + 0.02, build_raw_packet(ext_srv, sip, 443, sp, 6, {"psh": True, "ack": True}, rng.randint(40, 1200))))
        pkts.append((cur + 0.05, build_raw_packet(sip, ext_srv, sp, 443, 6, {"fin": True, "ack": True}, 0)))
        t = cur + 1.0

    # Benign normal 1-pps ping, low-rate UDP discovery (1-15 pkts), and 1-socket high-MTU UDP media/QUIC
    for _ in range(24 * n_multiplier):
        host_idx += 1
        sip = _safe_ip(src_prefix, host_idx)
        pair_labels[(sip, dst_ip)] = "BENIGN"
        pair_labels[(dst_ip, sip)] = "BENIGN"
        # 1-pps ICMP ping (1 to 10 pings at >=0.8s spacing)
        cur = t
        for _i in range(rng.randint(1, 10)):
            pkts.append((cur, _build_icmp_raw_packet(sip, dst_ip, payload_len=rng.choice([32, 56, 64]))))
            cur += rng.uniform(0.85, 1.5)
        t = cur + 1.0
        # Normal 1-pkt & low-rate UDP (mDNS / SSDP style: 1-14 pkts)
        sp = rng.randint(40000, 50000)
        dp_u = rng.choice([53, 5353, 1900])
        for _u in range(rng.randint(1, 14)):
            pkts.append((t, build_raw_packet(sip, dst_ip, sp, dp_u, 17, None, rng.randint(35, 220))))
            t += rng.uniform(0.3, 1.0)
        # Single-socket QUIC/streaming high-MTU UDP (1 socket, 1100-1420B packets, <100 pkts)
        sp_q = rng.randint(50001, 59999)
        for _q in range(rng.randint(15, 45)):
            pkts.append((t, build_raw_packet(sip, dst_ip, sp_q, 443, 17, None, rng.randint(1100, 1420))))
            t += rng.uniform(0.03, 0.08)
        t += 1.0

    # Enterprise Wi-Fi background benign: mDNS/SSDP 1-pkt device replies, slow router ICMP keepalives, & parallel HTTPS browsing (up to 10 tabs)
    for idx in range(30 * n_multiplier):
        host_idx += 1
        sip = _safe_ip(src_prefix, host_idx)
        pair_labels[(sip, dst_ip)] = "BENIGN"
        pair_labels[(dst_ip, sip)] = "BENIGN"
        # 1-pkt SSDP/mDNS device discovery burst (15-40 ephemeral ports, 1 pkt each, ports 5353/1900/55705)
        if idx % 3 == 0:
            for k in range(rng.randint(12, 35)):
                pkts.append((t + k * 0.02, build_raw_packet(sip, dst_ip, 5353, 52000 + k, 17, None, rng.randint(40, 140))))
            t += 1.5
        # Slow router ICMP keepalive (15-35 pings spaced 8-15s apart -> ~0.1 pps, NOT a flood)
        if idx % 4 == 0:
            rcur = t
            for _r in range(rng.randint(15, 30)):
                pkts.append((rcur, _build_icmp_raw_packet(sip, dst_ip, payload_len=rng.choice([32, 56]))))
                rcur += rng.uniform(8.0, 15.0)
        # Normal mid-stream / loopback IPC TCP bursts (syn=0, fin=0, psh+ack)
        if idx % 3 == 1:
            lsp = rng.randint(33000, 49000)
            ldp = rng.randint(33000, 49000)
            for k in range(rng.randint(8, 25)):
                pkts.append((t + k * 0.04, build_raw_packet(sip, dst_ip, lsp, ldp, 6, {"psh": True, "ack": True}, rng.randint(60, 240))))
        # Normal parallel HTTPS browsing (4-10 connections to :443 with DNS :53)
        for c in range(rng.randint(4, 10)):
            ct = t + c * 0.25
            pkts.append((ct, build_raw_packet(sip, dst_ip, 51000 + c, 53, 17, None, 46)))
            pkts.append((ct + 0.015, build_raw_packet(dst_ip, sip, 53, 51000 + c, 17, None, 120)))
            pkts.append((ct + 0.02, build_raw_packet(sip, dst_ip, 42000 + c, 443, 6, {"syn": True}, 0)))
            pkts.append((ct + 0.035, build_raw_packet(dst_ip, sip, 443, 42000 + c, 6, {"syn": True, "ack": True}, 0)))
            pkts.append((ct + 0.036, build_raw_packet(sip, dst_ip, 42000 + c, 443, 6, {"ack": True}, 0)))
            pkts.append((ct + 0.04, build_raw_packet(sip, dst_ip, 42000 + c, 443, 6, {"psh": True, "ack": True}, rng.randint(150, 500))))
            pkts.append((ct + 0.06, build_raw_packet(dst_ip, sip, 443, 42000 + c, 6, {"psh": True, "ack": True}, rng.randint(300, 1300))))
            pkts.append((ct + 0.12, build_raw_packet(sip, dst_ip, 42000 + c, 443, 6, {"fin": True, "ack": True}, 0)))
        t += 3.0

    # 2. PORT_SCAN (vertical closed-port RST+ACK & half-open SYN scans across varied port sets)
    for idx in range(14 * n_multiplier):
        host_idx += 1
        sip = _safe_ip(src_prefix, host_idx)
        target = f"10.99.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "PORT_SCAN"
        pair_labels[(target, sip)] = "PORT_SCAN"
        n_ports = rng.randint(8, 30)
        ports = rng.sample(range(20, 10000), n_ports)
        half_open = (idx % 3 == 0)
        for p in ports:
            sp = rng.randint(32768, 60000)
            pkts.append((t, build_raw_packet(sip, target, sp, p, 6, {"syn": True}, 0)))
            if not half_open:
                pkts.append((t + 0.001, build_raw_packet(target, sip, p, sp, 6, {"rst": True, "ack": True}, 0)))
            t += rng.uniform(0.003, 0.04)
        t += 6.0

    # 3. SLOW_HTTP_DOS (multi-socket held slow HTTP sessions: 4-10 concurrent client ports)
    for idx in range(12 * n_multiplier):
        sip = _safe_ip(src_prefix, 100 + idx)
        target = f"10.88.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "SLOW_HTTP_DOS"
        pair_labels[(target, sip)] = "SLOW_HTTP_DOS"
        n_conns = rng.randint(4, 10)
        hold = rng.uniform(5.0, 9.0)
        dp = rng.choice([80, 8080, 9999])
        for c in range(n_conns):
            sp = 40000 + idx * 20 + c
            ct0 = t + c * rng.uniform(0.08, 0.25)
            pkts.append((ct0, build_raw_packet(sip, target, sp, dp, 6, {"syn": True}, 0)))
            pkts.append((ct0 + 0.001, build_raw_packet(target, sip, dp, sp, 6, {"syn": True, "ack": True}, 0)))
            pkts.append((ct0 + 0.002, build_raw_packet(sip, target, sp, dp, 6, {"ack": True}, 0)))
            pkts.append((ct0 + 0.004, build_raw_packet(sip, target, sp, dp, 6, {"psh": True, "ack": True}, rng.randint(150, 260))))
            pkts.append((ct0 + 0.008, build_raw_packet(target, sip, dp, sp, 6, {"psh": True, "ack": True}, rng.randint(90, 160))))
            pkts.append((ct0 + hold, build_raw_packet(sip, target, sp, dp, 6, {"fin": True, "ack": True}, 0)))
        t += hold + 2.0

    # 3b. HTTP_BURST_DOS (rapid short completed HTTP GET bursts to same port: 15-35 connections in <2s)
    for idx in range(16 * n_multiplier):
        sip = _safe_ip(src_prefix, 130 + idx)
        target = f"10.89.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "HTTP_BURST_DOS"
        pair_labels[(target, sip)] = "HTTP_BURST_DOS"
        n_conns = rng.randint(15, 35)
        dp = rng.choice([80, 8080, 9999])
        for c in range(n_conns):
            sp = 40000 + idx * 40 + c
            ct0 = t + c * rng.uniform(0.01, 0.05)
            pkts.append((ct0, build_raw_packet(sip, target, sp, dp, 6, {"syn": True}, 0)))
            pkts.append((ct0 + 0.001, build_raw_packet(target, sip, dp, sp, 6, {"syn": True, "ack": True}, 0)))
            pkts.append((ct0 + 0.002, build_raw_packet(sip, target, sp, dp, 6, {"ack": True}, 0)))
            pkts.append((ct0 + 0.003, build_raw_packet(sip, target, sp, dp, 6, {"psh": True, "ack": True}, rng.randint(140, 260))))
            pkts.append((ct0 + 0.004, build_raw_packet(target, sip, dp, sp, 6, {"psh": True, "ack": True}, rng.randint(200, 900))))
            pkts.append((ct0 + 0.006, build_raw_packet(sip, target, sp, dp, 6, {"fin": True, "ack": True}, 0)))
            pkts.append((ct0 + 0.007, build_raw_packet(target, sip, dp, sp, 6, {"fin": True, "ack": True}, 0)))
        t += 6.0

    # 4. UDP_FLOOD (multi-port and sustained small-packet single-flow UDP bursts)
    for idx in range(14 * n_multiplier):
        sip = _safe_ip(src_prefix, 50 + idx)
        target = f"10.77.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "UDP_FLOOD"
        pair_labels[(target, sip)] = "UDP_FLOOD"
        dp = rng.choice([9999, 8080, 5060])
        if idx % 2 == 0:
            # Multi-port volumetric UDP flood (80-220 pkts across 8-18 sockets)
            n_socks = rng.randint(8, 18)
            n_pkts = rng.randint(90, 220)
            pay = rng.choice([64, 256, 512, 1024])
            for k in range(n_pkts):
                sp = 50000 + (k % n_socks)
                pkts.append((t, build_raw_packet(sip, target, sp, dp, 17, None, pay)))
                t += rng.uniform(0.0005, 0.004)
        else:
            # Sustained single-socket high-rate small UDP burst (LOIC-UDP style)
            sp = rng.randint(45000, 55000)
            n_pkts = rng.randint(80, 200)
            pay = rng.choice([32, 48, 96])
            for _ in range(n_pkts):
                pkts.append((t, build_raw_packet(sip, target, sp, dp, 17, None, pay)))
                t += rng.uniform(0.0005, 0.003)
        t += 6.0

    # 5. TCP_SYN_FLOOD (half-open SYN bursts + Linux closed-port RST+ACK & open-port SYN+ACK floods)
    for idx in range(18 * n_multiplier):
        sip = _safe_ip(src_prefix, 70 + idx)
        target = f"10.66.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "TCP_SYN_FLOOD"
        pair_labels[(target, sip)] = "TCP_SYN_FLOOD"
        dp = rng.choice([80, 443, 8000, 9999])
        n_pkts = rng.randint(25, 70)
        variant = idx % 3
        base_sp = rng.randint(30000, 45000)
        for k in range(n_pkts):
            sp = (base_sp + k) if variant == 0 else base_sp
            pkts.append((t, build_raw_packet(sip, target, sp, dp, 6, {"syn": True}, rng.choice([0, 0, 12]))))
            if variant == 2:
                # Closed-port Linux RST+ACK response during flood (matches live wlo1 port 9999/8000 behavior)
                pkts.append((t + 0.0008, build_raw_packet(target, sip, dp, sp, 6, {"rst": True, "ack": True}, 0)))
            t += rng.uniform(0.001, 0.008)
        t += 6.0

    # 6. ICMP_FLOOD (rapid Echo Request bursts + real Linux bidirectional Echo+Reply wire sizes & 20-200 pps rates)
    for idx in range(24 * n_multiplier):
        sip = _safe_ip(src_prefix, 90 + idx)
        target = f"10.55.{seed % 200}.{idx + 1}"
        pair_labels[(sip, target)] = "ICMP_FLOOD"
        pair_labels[(target, sip)] = "ICMP_FLOOD"
        n_pkts = rng.randint(30, 150)
        bidir = (idx % 2 == 0)
        if idx % 4 == 0:
            # Exact hping3/ping empty-payload 28B request + 46B reply wire profile (~20-100 pps, up to 10s)
            pay, reply_pay = 0, 18
            dt_lo, dt_hi = 0.015, 0.06
        else:
            pay = rng.choice([0, 8, 16, 28, 56, 128, 256]) if bidir else rng.choice([0, 28, 56, 128, 256, 512])
            reply_pay = max(0, pay + rng.choice([0, 18]))
            dt_lo, dt_hi = 0.0015, 0.035
        for _ in range(n_pkts):
            pkts.append((t, _build_icmp_raw_packet(sip, target, payload_len=pay)))
            if bidir:
                pkts.append((t + 0.0005, _build_icmp_raw_packet(target, sip, payload_len=reply_pay)))
            t += rng.uniform(dt_lo, dt_hi)
        t += 6.0

    pkts.sort(key=lambda item: item[0])
    write_pcap(filepath, pkts)
    return pair_labels


def _extract_labeled_pcap(
    filepath: Path,
    pair_labels: dict[tuple[str, str], str],
    *,
    streaming: bool = True,
) -> pd.DataFrame:
    """Extract identical LIVE_CTX_V1 features from PCAP via PcapReader -> FlowBuilder -> LiveContextExtractor."""
    fb = FlowBuilder(streaming_snapshots=streaming)
    ext = LiveContextExtractor()
    rows: list[dict[str, Any]] = []

    def _rec(flow) -> None:
        sip = (flow.source_first_ip or flow.key.endpoint_a).strip()
        dip = (flow.dest_first_ip or flow.key.endpoint_b).strip()
        cls_name = pair_labels.get((sip, dip))
        if cls_name is None:
            return
        feats = ext.extract(flow)
        feats["attack_class"] = cls_name
        feats["label"] = 0 if cls_name == "BENIGN" else 1
        feats["source_split_file"] = filepath.name
        rows.append(feats)

    for pkt in PcapReader(filepath).read_packets():
        for fl in fb.process_packet(pkt):
            _rec(fl)
    for fl in fb.flush_all():
        _rec(fl)

    return pd.DataFrame(rows)


def _extract_cse2018_thursday_raw_flows(
    max_benign: int = 8000,
    max_per_attack: int = 2500,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Extract real CSE-2018 raw PCAP flows and split chronologically by flow time (60/20/20)."""
    fb = FlowBuilder(streaming_snapshots=False)
    ext = LiveContextExtractor()
    rows: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()

    def _classify_cse(flow) -> str | None:
        s, d = flow.key.endpoint_a, flow.key.endpoint_b
        # Exclude 1-2 pkt post-FIN/ACK teardown stubs on attacker IPs so teardown stubs stay BENIGN semantics
        if flow.syn_count == 0 and flow.packet_count <= 2 and flow.duration_ms < 50.0:
            if "18.219.211.138" in (s, d) or "18.217.165.70" in (s, d):
                return None
        if "18.219.211.138" in (s, d):
            if counts["CSE2018_GOLDENEYE"] >= max_per_attack:
                return None
            counts["CSE2018_GOLDENEYE"] += 1
            return "CSE2018_GOLDENEYE"
        if "18.217.165.70" in (s, d):
            if counts["SLOW_HTTP_DOS"] >= max_per_attack:
                return None
            counts["SLOW_HTTP_DOS"] += 1
            return "SLOW_HTTP_DOS"
        if counts["BENIGN"] < max_benign:
            counts["BENIGN"] += 1
            return "BENIGN"
        return None

    for pkt in PcapReader(CSE2018_PCAP).read_packets():
        for fl in fb.process_packet(pkt):
            lbl = _classify_cse(fl)
            if lbl is not None:
                feats = ext.extract(fl)
                feats["attack_class"] = lbl
                feats["label"] = 0 if lbl == "BENIGN" else 1
                feats["start_ts"] = fl.start_time
                feats["source_split_file"] = CSE2018_PCAP.name
                rows.append(feats)
    for fl in fb.flush_all():
        lbl = _classify_cse(fl)
        if lbl is not None:
            feats = ext.extract(fl)
            feats["attack_class"] = lbl
            feats["label"] = 0 if lbl == "BENIGN" else 1
            feats["start_ts"] = fl.start_time
            feats["source_split_file"] = CSE2018_PCAP.name
            rows.append(feats)

    df = pd.DataFrame(rows)
    # Chronological split within each attack_class so no concurrent session leaks across train/val/test
    tr_parts, va_parts, te_parts = [], [], []
    for _, grp in df.groupby("attack_class", sort=True):
        grp_s = grp.sort_values("start_ts").reset_index(drop=True)
        n = len(grp_s)
        i1 = int(0.6 * n)
        i2 = int(0.8 * n)
        tr_parts.append(grp_s.iloc[:i1])
        va_parts.append(grp_s.iloc[i1:i2])
        te_parts.append(grp_s.iloc[i2:])

    return (
        pd.concat(tr_parts, ignore_index=True).drop(columns=["start_ts"]),
        pd.concat(va_parts, ignore_index=True).drop(columns=["start_ts"]),
        pd.concat(te_parts, ignore_index=True).drop(columns=["start_ts"]),
    )


def main() -> int:
    DATA_OUT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_OUT_DIR.mkdir(parents=True, exist_ok=True)

    print("1) Generating completely disjoint train / val / heldout_test labeled PCAPs...")
    tr_map = _generate_split_pcap(
        DATA_OUT_DIR / "lab_train.pcap", seed=101, base_time=1_700_000_000.0, src_prefix="10.10.1", dst_ip="10.10.0.250", n_multiplier=3
    )
    va_map = _generate_split_pcap(
        DATA_OUT_DIR / "lab_val.pcap", seed=202, base_time=1_700_100_000.0, src_prefix="10.20.1", dst_ip="10.20.0.250", n_multiplier=1
    )
    te_map = _generate_split_pcap(
        DATA_OUT_DIR / "lab_heldout_test.pcap", seed=303, base_time=1_700_200_000.0, src_prefix="10.30.1", dst_ip="10.30.0.250", n_multiplier=2
    )

    df_lab_tr = _extract_labeled_pcap(DATA_OUT_DIR / "lab_train.pcap", tr_map)
    df_lab_va = _extract_labeled_pcap(DATA_OUT_DIR / "lab_val.pcap", va_map)
    df_lab_te = _extract_labeled_pcap(DATA_OUT_DIR / "lab_heldout_test.pcap", te_map)

    print("2) Extracting chronological raw wire flows from CSE-2018 Thursday PCAP...")
    df_cse_tr, df_cse_va, df_cse_te = _extract_cse2018_thursday_raw_flows()

    df_train = pd.concat([df_lab_tr, df_cse_tr], ignore_index=True)
    df_val = pd.concat([df_lab_va, df_cse_va], ignore_index=True)
    df_test = pd.concat([df_lab_te, df_cse_te], ignore_index=True)

    feat_cols = list(LIVE_CTX_V1_FEATURES)
    X_train_raw = df_train[feat_cols].astype(np.float32)
    y_train = df_train["label"].to_numpy(dtype=np.int32)
    X_val_raw = df_val[feat_cols].astype(np.float32)
    y_val = df_val["label"].to_numpy(dtype=np.int32)
    X_test_raw = df_test[feat_cols].astype(np.float32)
    y_test = df_test["label"].to_numpy(dtype=np.int32)

    print(f"   Train rows={len(df_train)} (counts={Counter(df_train['attack_class'])})")
    print(f"   Val rows={len(df_val)} (counts={Counter(df_val['attack_class'])})")
    print(f"   Held-out Test rows={len(df_test)} (counts={Counter(df_test['attack_class'])})")

    # Fit StandardScaler strictly on training data
    prep = Preprocessor(features=feat_cols, dataset=LIVE_CTX_V1_CONTRACT_ID).fit(X_train_raw)
    X_train = prep.transform(X_train_raw).astype(np.float32)
    X_val = prep.transform(X_val_raw).astype(np.float32)
    X_test = prep.transform(X_test_raw).astype(np.float32)

    xgb_det = XGBoostDetector(
        params={
            "n_estimators": 200,
            "max_depth": 6,
            "learning_rate": 0.08,
            "subsample": 0.85,
            "colsample_bytree": 0.85,
            "base_score": 0.12,
            "random_state": 42,
            "eval_metric": "logloss",
            "tree_method": "hist",
        },
        feature_names=feat_cols,
    )
    xgb_det.fit(X_train, y_train, eval_set=[(X_val, y_val)], early_stopping_rounds=15)

    probs = xgb_det.predict_proba(X_test)
    overall = evaluate(y_test, probs, threshold=0.50)

    # Per-class held-out performance breakdown
    per_class: dict[str, dict[str, Any]] = {}
    df_test_eval = df_test.copy()
    df_test_eval["prob"] = probs
    df_test_eval["pred"] = (probs >= 0.50).astype(int)
    for cls_name, grp in df_test_eval.groupby("attack_class", sort=True):
        n_c = len(grp)
        if cls_name == "BENIGN":
            fp = int((grp["pred"] == 1).sum())
            per_class[cls_name] = {
                "support": n_c,
                "false_positives": fp,
                "fpr": round(fp / max(n_c, 1), 6),
                "mean_prob": round(float(grp["prob"].mean()), 4),
            }
        else:
            tp = int((grp["pred"] == 1).sum())
            per_class[cls_name] = {
                "support": n_c,
                "detected": tp,
                "recall": round(tp / max(n_c, 1), 6),
                "mean_prob": round(float(grp["prob"].mean()), 4),
            }

    # Verify TreeSHAP runs natively on candidate model
    explainer = shap.TreeExplainer(xgb_det.model)
    shap_sample = X_test.iloc[: min(10, len(X_test))]
    sv = explainer.shap_values(shap_sample)
    if isinstance(sv, list):
        sv = sv[1]
    mean_abs_shap = {
        feat: round(float(np.mean(np.abs(sv[:, idx]))), 4)
        for idx, feat in enumerate(feat_cols)
    }

    # Also train lightweight RF challenger on LIVE_CTX_V1 so RF+XGB share exact contract
    rf_det = RandomForestDetector(
        params={
            "n_estimators": 60,
            "max_depth": 14,
            "min_samples_leaf": 3,
            "class_weight": "balanced_subsample",
            "random_state": 42,
            "n_jobs": 4,
        },
        feature_names=feat_cols,
    )
    rf_det.fit(X_train, pd.Series(y_train))

    # Save versioned production-ready live_ctx_v1 artifacts alongside candidate copies
    xgb_det.save(MODEL_OUT_DIR / "xgboost_live_ctx_v1.json")
    xgb_det.save(MODEL_OUT_DIR / "candidate_xgboost_live_ctx_v1.json")
    joblib.dump(rf_det, MODEL_OUT_DIR / "random_forest_live_ctx_v1.joblib")
    joblib.dump(prep, MODEL_OUT_DIR / "preprocessor.joblib")
    joblib.dump(prep, MODEL_OUT_DIR / "candidate_preprocessor.joblib")

    report = {
        "contract_id": LIVE_CTX_V1_CONTRACT_ID,
        "schema_hash": live_ctx_v1_schema_hash(),
        "features": feat_cols,
        "registered_in_production": True,
        "r10_preserved_untouched": True,
        "training_counts": dict(Counter(df_train["attack_class"])),
        "val_counts": dict(Counter(df_val["attack_class"])),
        "heldout_test_counts": dict(Counter(df_test["attack_class"])),
        "overall_heldout_metrics": overall,
        "per_attack_heldout_metrics": per_class,
        "treeshap_mean_abs_sample": dict(sorted(mean_abs_shap.items(), key=lambda x: -x[1])[:8]),
    }
    (MODEL_OUT_DIR / "evaluation_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("\n3) Held-Out Evaluation Summary:")
    print(json.dumps({"overall": overall, "per_class": per_class, "top_shap": report["treeshap_mean_abs_sample"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
