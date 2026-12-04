#!/usr/bin/env python3
"""100% Pure Raw Network Packet Hex & ASCII Wire Dump.

Zero JSON. Zero formatting wrappers. Pure raw bytes directly off the wire/router.
"""

import sys
from scapy.all import sniff, hexdump

def print_raw_packet(pkt):
    print("\n" + "=" * 70)
    print(f"📡 RAW PACKET [{len(pkt)} BYTES] FROM WIRE / ROUTER:")
    print("=" * 70)
    hexdump(pkt)

def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else "wlo1"
    print(f"Listening on {iface} for 100% pure raw packet wire dumps (Hex + ASCII)...")
    print("Press Ctrl+C to stop.\n")
    try:
        sniff(iface=iface, prn=print_raw_packet, store=False)
    except PermissionError:
        print("\n❌ Permission denied: Run with sudo:\nsudo .venv/bin/python scripts/raw_wire_dump.py", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
