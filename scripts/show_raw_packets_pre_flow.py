#!/usr/bin/env python3
"""Demonstration script: Raw Packet Dissection BEFORE Flow Engine.

Captures raw wire frames directly via Linux AF_PACKET raw socket on wlo1
(Box 1) and prints the raw hex bytes, unpacked Ethernet / IPv4 / TCP headers,
and the resulting PacketInfo object BEFORE any Flow Engine aggregation (Box 2).
"""

import argparse
import datetime
import socket
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from xrlids.demo.pcap import PacketInfo, parse_packet_bytes


def format_hex_dump(data: bytes, max_bytes: int = 48) -> str:
    """Format raw bytes as hex string with spacing."""
    preview = data[:max_bytes]
    hex_str = " ".join(f"{b:02x}" for b in preview)
    if len(data) > max_bytes:
        hex_str += f" ... ({len(data)} bytes total)"
    return hex_str


def decode_and_print_raw_packet(pkt_index: int, raw_data: bytes, ts: float):
    now = datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]
    print("\n" + "═" * 84)
    print(f"📦 [BOX 1: RAW WIRE FRAME #{pkt_index}] — Captured at {now} | Frame Length: {len(raw_data)} bytes")
    print("═" * 84)

    # 1. Raw Bytes
    print(f"🔹 \033[1;33mRAW WIRE BYTES (Hex Dump):\033[0m")
    print(f"   {format_hex_dump(raw_data)}")

    # 2. Layer 2: Ethernet Header (14 bytes)
    if len(raw_data) >= 14:
        dst_mac = ":".join(f"{b:02x}" for b in raw_data[0:6])
        src_mac = ":".join(f"{b:02x}" for b in raw_data[6:12])
        eth_type = struct.unpack("!H", raw_data[12:14])[0]
        eth_desc = "IPv4 (0x0800)" if eth_type == 0x0800 else ("ARP (0x0806)" if eth_type == 0x0806 else f"0x{eth_type:04x}")
        print(f"\n🔹 \033[1;34mLAYER 2 (Ethernet Frame Header):\033[0m")
        print(f"   Source MAC:      {src_mac}")
        print(f"   Destination MAC: {dst_mac}")
        print(f"   EtherType:       {eth_desc}")

    # 3. Layer 3 & 4 Dissection via parse_packet_bytes()
    pkt_info = parse_packet_bytes(raw_data, ts)
    if pkt_info is None:
        print("\n🔹 \033[1;30mNon-IPv4 or short frame (Skipped before Flow Engine)\033[0m")
        return

    proto_name = "TCP (6)" if pkt_info.protocol == 6 else ("UDP (17)" if pkt_info.protocol == 17 else f"Protocol {pkt_info.protocol}")
    print(f"\n🔹 \033[1;32mLAYER 3 (IPv4 Network Header):\033[0m")
    print(f"   Source IP:       {pkt_info.src_ip}")
    print(f"   Destination IP:  {pkt_info.dst_ip}")
    print(f"   Transport Proto: {proto_name}")
    print(f"   IP Packet Len:   {pkt_info.packet_length} bytes")

    print(f"\n🔹 \033[1;35mLAYER 4 (Transport Header & Control Flags):\033[0m")
    print(f"   Source Port:     {pkt_info.src_port}")
    print(f"   Dest Port:       {pkt_info.dst_port}")
    if pkt_info.is_tcp:
        active_flags = []
        if pkt_info.syn: active_flags.append("SYN")
        if pkt_info.ack: active_flags.append("ACK")
        if pkt_info.fin: active_flags.append("FIN")
        if pkt_info.rst: active_flags.append("RST")
        if pkt_info.psh: active_flags.append("PSH")
        if pkt_info.urg: active_flags.append("URG")
        flags_str = ", ".join(active_flags) if active_flags else "None (NULL scan)"
        print(f"   TCP Flags (Hex): 0x{pkt_info.raw_flags:02x} [{flags_str}]")

    print(f"\n🔹 \033[1;36mINTERNAL DATA OBJECT (PacketInfo) Handed to Flow Engine (Box 2):\033[0m")
    print(f"   PacketInfo(")
    print(f"       timestamp={pkt_info.timestamp:.6f},")
    print(f"       src_ip='{pkt_info.src_ip}', dst_ip='{pkt_info.dst_ip}',")
    print(f"       src_port={pkt_info.src_port}, dst_port={pkt_info.dst_port}, protocol={pkt_info.protocol},")
    print(f"       packet_length={pkt_info.packet_length}, is_tcp={pkt_info.is_tcp}, raw_flags=0x{pkt_info.raw_flags:02x}")
    print(f"   )")
    print("─" * 84)
    print(f"➡️  \033[1;37mSTATUS: Standalone raw packet. NOT in a flow yet. Ready to enter Box 2 (Flow Engine).\033[0m")


def main():
    parser = argparse.ArgumentParser(description="Live Raw Packet Dissection BEFORE Flow Engine (Box 1 Demonstration)")
    parser.add_argument("--iface", default="wlo1", help="Network interface to capture on (default: wlo1)")
    parser.add_argument("--count", type=int, default=10, help="Number of raw packets to capture (default: 10, 0 = infinite)")
    args = parser.parse_args()

    print("╔══════════════════════════════════════════════════════════════════════════════════╗")
    print("║            XRL-IDARS — BOX 1: RAW PACKET WIRE DISSECTION DEMONSTRATOR            ║")
    print("║          Proving Packet Capture at Wire Level BEFORE Flow Engine Assembly        ║")
    print("╚══════════════════════════════════════════════════════════════════════════════════╝")
    print(f"Interface: \033[1;32m{args.iface}\033[0m | Max Packets: {args.count if args.count > 0 else 'Continuous'}")
    print("Opening raw Linux AF_PACKET socket... (Press Ctrl+C to stop)\n")

    try:
        # ETH_P_ALL = 0x0003
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        s.bind((args.iface, 0))
    except PermissionError:
        print("❌ Permission Denied: Raw AF_PACKET socket capture requires root / sudo.", file=sys.stderr)
        print(f"Run with: sudo .venv/bin/python {Path(__file__).name}", file=sys.stderr)
        sys.exit(1)
    except OSError as err:
        print(f"❌ Socket Error: {err}", file=sys.stderr)
        sys.exit(1)

    pkt_idx = 0
    try:
        while True:
            raw_bytes, _ = s.recvfrom(65535)
            ts = time.time()
            pkt_idx += 1
            decode_and_print_raw_packet(pkt_idx, raw_bytes, ts)

            if args.count > 0 and pkt_idx >= args.count:
                print(f"\n✅ Completed demonstration of {pkt_idx} raw packets captured before Flow Engine.")
                break
    except KeyboardInterrupt:
        print(f"\n🛑 Stopped by user. Total raw wire packets captured: {pkt_idx}")
    finally:
        s.close()


if __name__ == "__main__":
    main()
