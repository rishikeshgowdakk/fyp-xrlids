#!/usr/bin/env python3
"""Live packet sniffer terminal tool for XRL-IDARS.

Sniffs packets live on the specified interface (default: wlo1) and prints
them formatted cleanly line-by-line to stdout in real-time.
"""

import argparse
import datetime
import sys
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, sniff


def format_packet(pkt) -> str | None:
    now = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    pkt_len = len(pkt)

    if ARP in pkt:
        op = "WHO-HAS" if pkt[ARP].op == 1 else "IS-AT"
        return f"\033[90m{now}\033[0m | \033[33mARP  \033[0m | {pkt[ARP].psrc} -> {pkt[ARP].pdst} ({op}) | \033[36m{pkt_len} B\033[0m"

    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst
        if TCP in pkt:
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            flags = pkt[TCP].flags
            return f"\033[90m{now}\033[0m | \033[32mTCP  \033[0m | {src}:{sport} -> {dst}:{dport} \033[35m[{flags}]\033[0m | \033[36m{pkt_len} B\033[0m"
        elif UDP in pkt:
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            return f"\033[90m{now}\033[0m | \033[34mUDP  \033[0m | {src}:{sport} -> {dst}:{dport} | \033[36m{pkt_len} B\033[0m"
        elif ICMP in pkt:
            itype = pkt[ICMP].type
            icode = pkt[ICMP].code
            label = "Echo-Req" if itype == 8 else ("Echo-Reply" if itype == 0 else f"type={itype}")
            return f"\033[90m{now}\033[0m | \033[31mICMP \033[0m | {src} -> {dst} ({label}) | \033[36m{pkt_len} B\033[0m"
        else:
            return f"\033[90m{now}\033[0m | \033[37mIP   \033[0m | {src} -> {dst} (proto {pkt[IP].proto}) | \033[36m{pkt_len} B\033[0m"

    if IPv6 in pkt:
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst
        proto = "TCP6" if TCP in pkt else ("UDP6" if UDP in pkt else "IPv6")
        return f"\033[90m{now}\033[0m | \033[36m{proto:<5}\033[0m | {src} -> {dst} | \033[36m{pkt_len} B\033[0m"

    return None


def main():
    parser = argparse.ArgumentParser(description="Live packet sniffer for XRL-IDARS")
    parser.add_argument("--iface", default="wlo1", help="Network interface to sniff (default: wlo1)")
    parser.add_argument("--bpf", default=None, help="Optional BPF filter (e.g. 'tcp or udp')")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    args = parser.parse_args()

    print("=" * 80)
    print(f"📡 XRL-IDARS Live Packet Wire Sniffer — Interface: \033[1;32m{args.iface}\033[0m")
    if args.bpf:
        print(f"🔍 BPF Filter: {args.bpf}")
    print("⚡ Streaming raw wire frames in real-time... (Press Ctrl+C to stop)")
    print("=" * 80)
    print(f"{'TIME':<12} | {'PROTO':<5} | {'ENDPOINTS & FLAGS':<45} | {'LENGTH'}")
    print("-" * 80)

    count = 0
    def _cb(pkt):
        nonlocal count
        formatted = format_packet(pkt)
        if formatted:
            count += 1
            print(formatted)

    try:
        sniff(iface=args.iface, filter=args.bpf, prn=_cb, store=False, count=args.count)
    except KeyboardInterrupt:
        print(f"\n\n🛑 Sniffer stopped. Captured {count} live packets.")
    except PermissionError:
        print("\n❌ Permission denied: Raw socket sniffing requires root / sudo privileges.", file=sys.stderr)
        print("Run with: sudo .venv/bin/python scripts/live_sniff_cli.py", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
