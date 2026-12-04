#!/usr/bin/env python3
"""Cross-Platform Live Attack Generator for XRL-IDARS (Windows + Linux + macOS).

Run this script from a SECOND laptop on the same Wi-Fi/LAN (or locally) to launch
a real live DDoS, TCP SYN/Connection Flood, UDP Flood, HTTP Flood, or Port Scan
against the XRL-IDARS defender laptop.

Works out-of-the-box on BOTH Windows and Linux using pure Python sockets (no Npcap
or root required for ddos / http_flood / udp_flood / port_scan), and optionally uses
Scapy raw frames for spoofed/half-open SYN floods when --raw is specified.

Examples (run on the attacking laptop):
  python scripts/live_terminal_attack.py --target 192.168.1.25 --type ddos
  python scripts/live_terminal_attack.py --target 192.168.1.25 --type udp_flood
  python scripts/live_terminal_attack.py --target 192.168.1.25 --type http_flood --port 8000
  python scripts/live_terminal_attack.py --target 192.168.1.25 --type port_scan
  python scripts/live_terminal_attack.py --target 192.168.1.25 --type syn_flood --raw
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import socket
import sys
import threading
import time


def _validate_private_or_loopback_target(target_ip: str) -> str:
    """Restrict testing strictly to loopback (127.0.0.0/8) or private LAN (RFC1918) lab IPs."""
    cleaned = str(target_ip).strip()
    if cleaned.lower() == "lo":
        cleaned = "127.0.0.1"
    ip_obj = ipaddress.ip_address(cleaned)
    if not (ip_obj.is_loopback or ip_obj.is_private):
        raise ValueError(
            f"SAFETY BLOCK: '{cleaned}' is a public IP. Only loopback (127.0.0.1) or private LAN (RFC1918) targets are permitted."
        )
    return cleaned


def _ml_http_keepalive_dos(target_ip: str, port: int, flows: int = 6, hold_s: float = 6.2) -> int:
    """Slow/Keep-Alive HTTP DoS against listener on `port` (triggers Unified XGBoost ~0.94 + DQN ISOLATE)."""
    n = max(1, min(flows, 25))
    done = 0
    lock = threading.Lock()

    def _one(idx: int) -> None:
        nonlocal done
        req = (
            f"GET /ml-slow-dos?session={idx} HTTP/1.1\r\n"
            f"Host: {target_ip}:{port}\r\n"
            "User-Agent: XRL-IDARS-SlowHTTPValidator/1.0\r\n"
            "Accept: text/html,*/*;q=0.8\r\n"
            "Connection: keep-alive\r\n"
            + "X-Pad: " + ("x" * 105) + "\r\n\r\n"
        ).encode("ascii")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(hold_s + 4.0)
        try:
            s.connect((target_ip, port))
            s.sendall(req)
            s.recv(4096)
            time.sleep(hold_s)
            with lock:
                done += 1
        except OSError:
            pass
        finally:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    threads = [threading.Thread(target=_one, args=(i + 1,), daemon=True) for i in range(n)]
    for t in threads:
        t.start()
        time.sleep(0.18)
    for t in threads:
        t.join(timeout=hold_s + 5.0)
    return done


def _detect_local_ip(target_ip: str | None = None) -> str:
    for probe in ((target_ip or "8.8.8.8", 80), ("8.8.8.8", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = str(s.getsockname()[0])
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return "127.0.0.1"


def _tcp_connect_flood(target_ip: str, port: int, count: int, workers: int) -> tuple[int, int]:
    """Rapid multi-flow TCP/HTTP connection flood (triggers RULE-DDOS-FLOOD + XGBoost + DQN)."""
    payload = (
        f"GET /?ddos_probe=1 HTTP/1.1\r\nHost: {target_ip}\r\n"
        f"User-Agent: XRL-IDARS-StressTest/1.0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")

    sent = 0
    connected = 0

    def _one(_idx: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.35)
        try:
            s.connect((target_ip, port))
            try:
                s.sendall(payload)
            except OSError:
                pass
            return True
        except OSError:
            return False
        finally:
            try:
                s.close()
            except OSError:
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for ok in pool.map(_one, range(count)):
            sent += 1
            if ok:
                connected += 1
    return sent, connected


def _udp_flood(target_ip: str, port: int, count: int, payload_bytes: int = 512) -> int:
    """Multi-port volumetric UDP flood (works on Windows & Linux without admin)."""
    payload = b"XRLIDS_UDP_FLOOD_" + (b"A" * max(16, payload_bytes - 17))
    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(20)]
    sent = 0
    try:
        for i in range(count):
            sock = sockets[i % len(sockets)]
            try:
                sock.sendto(payload, (target_ip, port))
                sent += 1
            except OSError:
                pass
            if i % 25 == 0:
                time.sleep(0.002)
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass
    return sent


def _port_scan(target_ip: str, ports: list[int], workers: int = 16) -> int:
    """Vertical TCP SYN/connect port scan across distinct ports (triggers RULE-PORT-SCAN-MULTI-FLOW)."""
    def _probe(p: int) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.25)
        try:
            s.connect_ex((target_ip, p))
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(_probe, ports))
    return len(ports)


def _raw_syn_flood(target_ip: str, port: int, count: int, iface: str | None) -> int:
    """Raw Scapy TCP SYN flood (requires root on Linux or Admin + Npcap on Windows)."""
    try:
        from scapy.all import IP, TCP, send  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError("Scapy is required for --raw mode; omit --raw for standard socket flood.") from exc

    pkts = [
        IP(dst=target_ip) / TCP(sport=40000 + (i % 15000), dport=port, flags="S", seq=1000 + i * 64)
        for i in range(count)
    ]
    kwargs = {"verbose": False}
    if iface:
        kwargs["iface"] = iface
    send(pkts, **kwargs)
    return len(pkts)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Cross-platform live attack generator (Windows/Linux) for XRL-IDARS SOC demonstration"
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Defender laptop LAN IP address shown in the XRL-IDARS dashboard (e.g. 192.168.1.25)",
    )
    parser.add_argument(
        "--type",
        choices=["ddos", "ml_dos", "syn_flood", "udp_flood", "http_flood", "port_scan", "syn_burst", "http_burst"],
        default="ddos",
        help="Attack type (default: ddos; use ml_dos against port 9999 listener for pure XGBoost ~0.94 detection)",
    )
    parser.add_argument("--port", type=int, default=9999, help="Target port (default: 9999; avoid 8000 on same laptop)")
    parser.add_argument("--count", type=int, default=None, help="Override packet/connection count")
    parser.add_argument("--workers", type=int, default=24, help="Concurrent threads for flood attacks (default: 24)")
    parser.add_argument("--raw", action="store_true", help="Use Scapy raw L3 SYN packets (needs root/Admin+Npcap)")
    parser.add_argument("--iface", default=None, help="Optional network interface name for --raw mode")
    args = parser.parse_args()

    try:
        target_ip = _validate_private_or_loopback_target(args.target)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    local_ip = _detect_local_ip(target_ip)
    if target_ip in {"127.0.0.1", local_ip} and args.port == 8000:
        print(
            "[WARNING] Port 8000 on the same host is filtered out as browser UI polling! Switching to port 9999.",
            file=sys.stderr,
        )
        args.port = 9999

    atk = args.type
    if atk == "syn_burst":
        atk = "syn_flood"
    elif atk == "http_burst":
        atk = "http_flood"

    print("=" * 72)
    print("  XRL-IDARS Cross-Platform Live Attack Generator (Windows & Linux)")
    print(f"  Platform      : {sys.platform}")
    print(f"  Attacker IP   : {local_ip}")
    print(f"  Defender IP   : {target_ip}:{args.port}")
    print(f"  Attack Profile: {atk.upper()}{' (RAW SCAPY)' if args.raw else ' (STANDARD SOCKETS)'}")
    print("=" * 72)

    t0 = time.perf_counter()
    if atk == "ddos":
        # Combined multi-vector DDoS: rapid TCP connection flood + UDP burst
        n_tcp = min(args.count or 80, 150)
        n_udp = min(max(300, (args.count or 350)), 800)
        print(f"[1/2] Launching TCP connection flood ({n_tcp} rapid flows -> {target_ip}:{args.port})...")
        sent_tcp, conn_tcp = _tcp_connect_flood(target_ip, args.port, n_tcp, args.workers)
        print(f"      TCP flood sent={sent_tcp} (handshakes={conn_tcp})")
        print(f"[2/2] Launching multi-port UDP flood ({n_udp} packets -> {target_ip}:{args.port})...")
        sent_udp = _udp_flood(target_ip, args.port, n_udp)
        print(f"      UDP flood sent={sent_udp} packets")
    elif atk == "ml_dos":
        n_flows = min(args.count or 6, 25)
        print(
            f"Launching Slow/Keep-Alive HTTP DoS ({n_flows} flows, 6.2s hold -> {target_ip}:{args.port}; "
            "ensure defender runs `live_wire_demo_tool.py --listen-only`)..."
        )
        done = _ml_http_keepalive_dos(target_ip, args.port, flows=n_flows)
        print(f"Completed {done} HTTP DoS flows (triggers Unified XGBoost ~0.94 + Dueling DQN ISOLATE)")
    elif atk == "syn_flood":
        n_pkts = min(args.count or 80, 150)
        if args.raw:
            sent = _raw_syn_flood(target_ip, args.port, n_pkts, args.iface)
            print(f"Sent {sent} raw TCP SYN packets -> {target_ip}:{args.port}")
        else:
            # Non-blocking rapid SYN attempts across ephemeral ports to a closed/filtered or open port
            sent, conn = _tcp_connect_flood(target_ip, args.port, n_pkts, args.workers)
            print(f"Sent {sent} rapid TCP SYN/connect attempts -> {target_ip}:{args.port} (connected={conn})")
    elif atk == "http_flood":
        n_req = min(args.count or 100, 150)
        sent, conn = _tcp_connect_flood(target_ip, args.port, n_req, args.workers)
        print(f"Sent {sent} rapid HTTP/TCP flood connections -> {target_ip}:{args.port} (connected={conn})")
    elif atk == "udp_flood":
        n_udp = min(args.count or 400, 800)
        sent = _udp_flood(target_ip, args.port, n_udp)
        print(f"Sent {sent} UDP flood packets across 20 ephemeral ports -> {target_ip}:{args.port}")
    elif atk == "port_scan":
        ports = [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
            1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000, 9200, 27017,
        ]
        if args.count:
            ports = list(range(20, 20 + max(10, min(args.count, 100))))
        scanned = _port_scan(target_ip, ports, args.workers)
        print(f"Probed {scanned} TCP ports on {target_ip}")

    elapsed = time.perf_counter() - t0
    print(f"\nCompleted in {elapsed:.2f}s.")
    print("Check the defender XRL-IDARS Dashboard -> Attack detected + TreeSHAP + Dueling DQN RL response!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
