#!/usr/bin/env python3
"""Real-time live terminal packet monitor for XRL-IDARS.

Connects to the active live capture session and displays a live-updating
terminal dashboard matching the web UI's 'Packets Sniffed' count in real-time.
"""

import json
import os
import sys
import time
import urllib.request

URL = "http://127.0.0.1:8000/api/live"

def main():
    print("\033[?25l", end="")  # hide cursor
    try:
        while True:
            try:
                with urllib.request.urlopen(URL, timeout=1.0) as resp:
                    data = json.loads(resp.read().decode())
                
                counters = data.get("counters", {})
                packets = counters.get("packets", 0)
                flows = counters.get("flows", 0)
                threats = counters.get("alerts", 0)
                pps = counters.get("packets_per_s", 0.0)
                elapsed = counters.get("elapsed_s", 0.0)
                iface = data.get("interface", "wlo1") or "wlo1"
                status = data.get("status", "RUNNING")
                recent_flows = data.get("recent_flows", [])

                # Clear and print
                os.system("clear")
                print("╔══════════════════════════════════════════════════════════════════════════╗")
                print("║        XRL-IDARS — REAL-TIME UBUNTU TERMINAL WIRE SNIFFER MONITOR        ║")
                print("╚══════════════════════════════════════════════════════════════════════════╝")
                print(f" Interface : \033[1;32m{iface}\033[0m          Status: \033[1;36m{status.upper()}\033[0m")
                print(f" Duration  : {elapsed:.1f}s")
                print("─" * 76)
                print(f" 📡 \033[1;33mPACKETS SNIFFED\033[0m       : \033[1;32m{packets:,}\033[0m observed raw wire packets")
                print(f" 🔄 \033[1;34mFlows Reassembled\033[0m     : \033[1;37m{flows:,}\033[0m bidirectional flows")
                print(f" ⚡ \033[1;35mThroughput Rate\033[0m       : \033[1;37m{pps:.1f}\033[0m packets / second")
                print(f" 🚨 \033[1;31mThreats Flagged\033[0m       : \033[1;31m{threats:,}\033[0m alerts")
                print("─" * 76)
                print(" 📦 LATEST FLOWS SNIFFED OFF THE WIRE:")
                if recent_flows:
                    for f in recent_flows[-6:]:
                        src = f.get("src_endpoint", "unknown")
                        dst = f.get("dst_endpoint", "unknown")
                        proto = f.get("protocol", "TCP")
                        pkts = f.get("packet_count", 0)
                        verdict = f.get("prediction_label", "BENIGN")
                        score = f.get("attack_score", 0.0)
                        col = "\033[1;31m" if verdict == "ATTACK" else "\033[1;32m"
                        print(f"   [{proto:<4}] {src:<21} -> {dst:<21} ({pkts:>3} pkts) | {col}{verdict:<6}\033[0m ({score*100:>4.1f}%)")
                else:
                    print("   Waiting for incoming wire flows...")
                print("═" * 76)
                print(" Press Ctrl+C to exit monitor (Sniffing continues in background)")
            except urllib.error.URLError:
                os.system("clear")
                print("⚠️  Waiting for XRL-IDARS server at http://127.0.0.1:8000 ...")
                print("Make sure the dashboard server is running:")
                print("  sudo .venv/bin/python dashboard/server.py 8000 --live --iface wlo1")
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\033[?25h\nMonitor stopped.")
    finally:
        print("\033[?25h", end="")

if __name__ == "__main__":
    main()
