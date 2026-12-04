#!/usr/bin/env python3
"""Self-Contained Live Wire (lo & wlo1) Demonstration Testing Harness for XRL-IDARS.

Generates bounded, RFC1918/loopback-restricted real OS network traffic over:
  - Loopback (`lo` -> 127.0.0.1)
  - Active Wi-Fi / LAN interface (`wlo1` / local LAN IP, or from a 2nd lab laptop)

Spins up an ephemeral local HTTP/TCP + UDP target listener on port 9999 so that
XRL-IDARS running in "Live Network Capture (Real Wire)" mode exercises:
  1. Unified XGBoost + Random Forest ML perception (including `ML Only` mode)
  2. Deterministic RFC & Multi-Flow DDoS / Port-Scan Rule Engine
  3. Native TreeSHAP local feature attributions
  4. 6D Causal Dueling DQN graduated policy (`ALLOW`, `RATE_LIMIT`, `ISOLATE`)
  5. Deterministic Safety Shield (`ISOLATE` permitted on non-critical hosts vs
     `CRITICAL_HOST_EXEMPTION -> ALERT` on protected local `wlo1` interface IP)

Safety Invariants:
  - Strictly restricted to loopback (127.0.0.0/8) or private LAN (RFC1918) lab IPs.
    Public/external internet targets are rejected immediately.
  - Strictly bounded flow, packet, and duration limits (cannot cause real DoS).
"""

from __future__ import annotations

import argparse
import concurrent.futures
from datetime import datetime, timezone
import hashlib
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_DEMO_PORT = 9999
DASHBOARD_PORT_DEFAULT = 8000
MAX_FLOWS_HARD_CAP = 120
MAX_UDP_PACKETS_HARD_CAP = 600

# Calibrated HTTP responses:
# 1) 875-byte HTTP/1.1 keep-alive segment (~927B IPv4 wire packet) matching CSE-2018/CIC-2017 SlowHTTP/GoldenEye profile
_ML_DOS_BODY = (
    b"<html><head><title>XRL-IDARS Live ML Target</title></head><body>"
    + (b"A" * 675)
    + b"</body></html>"
)
_ML_DOS_HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: XRL-IDARS-LiveDemo/1.0\r\n"
    b"Content-Type: text/html\r\n"
    + f"Content-Length: {len(_ML_DOS_BODY)}\r\n".encode("ascii")
    + b"Connection: keep-alive\r\n\r\n"
    + _ML_DOS_BODY
)

# 2) Multi-segment ~2.8 KB normal web response for quick benign HTTP flows
_BENIGN_BODY = (
    b"<html><head><title>Normal Portal</title></head><body>"
    + (b"Welcome to the campus portal. " * 90)
    + b"</body></html>"
)
_BENIGN_HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: XRL-IDARS-LiveDemo/1.0\r\n"
    b"Content-Type: text/html\r\n"
    + f"Content-Length: {len(_BENIGN_BODY)}\r\n".encode("ascii")
    + b"Connection: close\r\n\r\n"
    + _BENIGN_BODY
)


def get_interface_ipv4(ifname: str) -> str | None:
    """Resolve the IPv4 address assigned to a Linux interface (e.g., 'wlo1' or 'lo')."""
    if ifname == "lo":
        return "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            packed = fcntl.ioctl(
                s.fileno(),
                0x8915,  # SIOCGIFADDR
                struct.pack("256s", ifname[:15].encode("utf-8")),
            )
            return socket.inet_ntoa(packed[20:24])
    except OSError:
        return None


def detect_outbound_lan_ip() -> str:
    """Detect active outbound LAN IPv4 address without sending wire packets."""
    for probe in (("8.8.8.8", 80), ("192.168.1.1", 80), ("10.0.0.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = str(s.getsockname()[0])
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    return "127.0.0.1"


def validate_live_demo_target(target: str, port: int, dashboard_port: int = DASHBOARD_PORT_DEFAULT) -> str:
    """Validate that target IP is strictly loopback or private RFC1918 lab space."""
    cleaned = str(target).strip()
    if cleaned.lower() == "lo":
        cleaned = "127.0.0.1"
    elif cleaned.lower() in ("wlo1", "wlan0", "eth0", "auto", "lan"):
        resolved = get_interface_ipv4(cleaned) if cleaned.lower() not in ("auto", "lan") else None
        cleaned = resolved or detect_outbound_lan_ip()

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        # Attempt dynamic DNS / mDNS (.local) IPv4 resolution, then validate resolved IP
        try:
            infos = socket.getaddrinfo(cleaned, port, socket.AF_INET, socket.SOCK_STREAM)
            resolved_ip = str(infos[0][4][0])
            ip_obj = ipaddress.ip_address(resolved_ip)
            cleaned = resolved_ip
        except (OSError, IndexError, ValueError):
            raise ValueError(
                f"Could not resolve target '{target}' (mDNS/DNS unavailable on this network). "
                "Use the numeric private LAN IPv4 printed by Laptop 1's listener instead."
            ) from exc

    if ip_obj.version != 4:
        raise ValueError(f"Only IPv4 lab targets are supported, got '{cleaned}'.")

    if not (ip_obj.is_loopback or ip_obj.is_private):
        raise ValueError(
            f"SAFETY BLOCK: Target '{cleaned}' is a public/external IP address. "
            "This defensive testing tool only permits loopback (127.0.0.0/8) or private LAN (RFC1918) lab targets."
        )

    if port <= 0 or port > 65535:
        raise ValueError(f"Port must be in 1..65535, got {port}.")

    local_ips = {"127.0.0.1", detect_outbound_lan_ip()}
    if cleaned in local_ips and port == dashboard_port:
        raise ValueError(
            f"Target port {port} matches the XRL-IDARS dashboard HTTP port ({dashboard_port}). "
            f"Same-host traffic on port {dashboard_port} is filtered out as UI polling; use --port {DEFAULT_DEMO_PORT}."
        )

    return cleaned


def resolve_listen_bind_host(bind_host: str | None = None, port: int = DEFAULT_DEMO_PORT) -> str:
    """Resolve bind IPv4 for --listen-only mode, defaulting to 0.0.0.0 for dynamic Wi-Fi/LAN reachability."""
    if port <= 0 or port > 65535:
        raise ValueError(f"Port must be in 1..65535, got {port}.")
    if bind_host is None or not str(bind_host).strip():
        return "0.0.0.0"
    cleaned = str(bind_host).strip()
    if cleaned in ("0.0.0.0", "*"):
        return "0.0.0.0"
    return validate_live_demo_target(cleaned, port)


def _build_zero_install_client_script(defender_ip: str, port: int) -> bytes:
    """Build a self-contained, zero-dependency Python stdlib script for Laptop 2."""
    code = f'''#!/usr/bin/env python3
import concurrent.futures, datetime, os, socket, struct, sys, threading, time

TARGET = "{defender_ip}"
PORT = {port}
MODE = (sys.argv[1] if len(sys.argv) > 1 else "benign").lower()

def _local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((TARGET, PORT))
            return s.getsockname()[0]
    except OSError:
        return "unknown"

SRC_IP = _local_ip()
TS_START = datetime.datetime.now(datetime.timezone.utc).isoformat()
print("=" * 72)
print(f"  XRL-IDARS Physical Laptop-2 Wire Client")
print(f"  Timestamp (UTC) : {{TS_START}}")
print(f"  Laptop-2 Src IP : {{SRC_IP}}  -->  Defender Laptop-1 : {{TARGET}}:{{PORT}}")
print(f"  Scenario        : {{MODE.upper()}} (Advisory-Only Evaluation)")
print("=" * 72)

def benign(n=4):
    print(f"\\n[BENIGN] Sending {{n}} HTTP GET /benign requests...")
    req = f"GET /benign HTTP/1.1\\r\\nHost: {{TARGET}}:{{PORT}}\\r\\nConnection: close\\r\\n\\r\\n".encode()
    ok, total_rx = 0, 0
    for idx in range(1, n + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(3.0)
        try:
            s.connect((TARGET, PORT))
            lport = s.getsockname()[1]
            s.sendall(req)
            rx = b""
            while True:
                c = s.recv(4096)
                if not c: break
                rx += c
            status_line = rx.splitlines()[0].decode("latin1", "replace") if rx else "EMPTY"
            total_rx += len(rx); ok += 1
            print(f"  • Flow {{idx}}: {{SRC_IP}}:{{lport}} -> {{TARGET}}:{{PORT}} | {{status_line}} ({{len(rx)}} B)")
        except OSError as e:
            print(f"  • Flow {{idx}} failed: {{e}}")
        finally: s.close()
        time.sleep(0.10)
    print(f"  Summary: {{ok}}/{{n}} completed, {{total_rx}} bytes received.")

def port_scan():
    ports = [21,22,23,25,53,80,110,139,143,443,445,1433,3306,3389,5432,6379,8080,8443,9090,PORT]
    print(f"\\n[SCAN] Probing {{len(ports)}} distinct TCP ports on {{TARGET}}...")
    open_ports = []
    def _p(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(0.30)
        try:
            rc = s.connect_ex((TARGET, p))
            if rc == 0: open_ports.append(p)
        except OSError: pass
        finally: s.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        list(ex.map(_p, ports))
    print(f"  Summary: {{len(ports)}} ports probed from {{SRC_IP}}, open={{sorted(open_ports)}}.")

def ml_dos(n=6, hold=6.2):
    print(f"\\n[ML_DOS] Running {{n}} Slow/Keep-Alive HTTP flows ({{hold}}s hold -> triggers Unified XGBoost + TreeSHAP + DQN)...")
    pad = "x" * 105
    done = []
    lock = threading.Lock()
    def _w(i):
        req = (f"GET /ml-slow-dos?id={{i}} HTTP/1.1\\r\\nHost: {{TARGET}}:{{PORT}}\\r\\n"
               f"User-Agent: XRL-IDARS-SlowHTTPValidator/1.0\\r\\nAccept: text/html,*/*;q=0.8\\r\\n"
               f"Connection: keep-alive\\r\\nX-Pad: {{pad}}\\r\\n\\r\\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(hold + 4.0)
        try:
            s.connect((TARGET, PORT))
            lport = s.getsockname()[1]
            s.sendall(req)
            rx = s.recv(4096)
            status_line = rx.splitlines()[0].decode("latin1", "replace") if rx else "EMPTY"
            time.sleep(hold)
            with lock:
                done.append((i, lport, len(rx), status_line))
        except OSError: pass
        finally:
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            s.close()
    ts = [threading.Thread(target=_w, args=(i,)) for i in range(1, n + 1)]
    for t in ts: t.start(); time.sleep(0.18)
    for t in ts: t.join(hold + 5.0)
    for idx, lp, rlen, st in sorted(done):
        print(f"  • Flow {{idx}}: {{SRC_IP}}:{{lp}} -> {{TARGET}}:{{PORT}} | {{st}} ({{rlen}} B, held {{hold}}s)")
    print(f"  Summary: {{len(done)}}/{{n}} Slow-HTTP ML flows completed.")

def ddos(n_tcp=45, n_udp=300):
    print(f"\\n[DDOS] Sending {{n_tcp}} rapid TCP connections + {{n_udp}} UDP datagrams (triggers RULE-DDOS-FLOOD + advisory DQN)...")
    req = f"GET /?ddos=1 HTTP/1.1\\r\\nHost: {{TARGET}}:{{PORT}}\\r\\nConnection: close\\r\\n\\r\\n".encode()
    def _t(_):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(0.4)
        try: s.connect((TARGET, PORT)); s.sendall(req); return 1
        except OSError: return 0
        finally: s.close()
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        tok = sum(ex.map(_t, range(n_tcp)))
    us = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(18)]
    payload = b"XRLIDS_DDOS_UDP_" + (b"D" * 496)
    uok = 0
    for i in range(n_udp):
        try: us[i % len(us)].sendto(payload, (TARGET, PORT)); uok += 1
        except OSError: pass
        if i % 30 == 0: time.sleep(0.002)
    for s in us: s.close()
    print(f"  Summary: {{tok}} TCP connections + {{uok}} UDP packets transmitted (advisory mode; connectivity remains open).")

def udp_flood(n_udp=260):
    n_udp = max(100, min(int(n_udp), 350))
    print(f"\\n[UDP_FLOOD] Sending {{n_udp}} bounded UDP packets across 18 source sockets -> {{TARGET}}:{{PORT}}...")
    us = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(18)]
    payload = b"XRLIDS_UDP_FLOOD_" + (b"U" * 111)
    uok = 0
    try:
        for i in range(n_udp):
            try:
                us[i % len(us)].sendto(payload, (TARGET, PORT))
                uok += 1
            except OSError:
                pass
            if i % 20 == 0:
                time.sleep(0.005)
    finally:
        for s in us: s.close()
    print(f"  Summary: {{uok}}/{{n_udp}} bounded UDP flood packets transmitted.")

def _checksum(data: bytes) -> int:
    if len(data) % 2: data += b"\\x00"
    s = sum(struct.unpack(f"!{{len(data)//2}}H", data))
    s = (s >> 16) + (s & 0xffff)
    s += (s >> 16)
    return (~s) & 0xffff

def syn_flood(n_syn=40):
    n_syn = max(20, min(int(n_syn), 80))
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print(f"\\n[SYN_FLOOD] Raw half-open TCP SYN generation requires root privileges on Laptop 2.")
        print(f"  Run: sudo python3 test.py syn_flood   (bounded {{n_syn}} half-open SYNs -> {{TARGET}}:{{PORT}})")
        sys.exit(2)
    print(f"\\n[SYN_FLOOD] Sending {{n_syn}} bounded raw half-open TCP SYN packets -> {{TARGET}}:{{PORT}}...")
    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    src_b = socket.inet_aton(SRC_IP if SRC_IP != "unknown" else "127.0.0.1")
    dst_b = socket.inet_aton(TARGET)
    sent = 0
    try:
        for i in range(n_syn):
            sport = 42000 + (i % 40)
            tcp_wo_csum = struct.pack("!HHIIBBHHH", sport, PORT, 1000 + i * 64, 0, (5 << 4), 0x02, 8192, 0, 0)
            pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, socket.IPPROTO_TCP, len(tcp_wo_csum))
            tcp_csum = _checksum(pseudo + tcp_wo_csum)
            tcp_hdr = struct.pack("!HHIIBBHHH", sport, PORT, 1000 + i * 64, 0, (5 << 4), 0x02, 8192, tcp_csum, 0)
            ip_hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | 5, 0, 20 + len(tcp_hdr), 20000 + i, 0x4000, 64, socket.IPPROTO_TCP, 0, src_b, dst_b)
            raw_sock.sendto(ip_hdr + tcp_hdr, (TARGET, 0))
            sent += 1
            time.sleep(0.01)
    finally:
        raw_sock.close()
    print(f"  Summary: {{sent}}/{{n_syn}} bounded raw half-open SYN packets transmitted.")

def icmp_flood(n_icmp=40):
    n_icmp = max(20, min(int(n_icmp), 80))
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        print(f"\\n[ICMP_FLOOD] High-rate ICMP echo flood requires root privileges on Laptop 2.")
        print(f"  Run: sudo python3 test.py icmp_flood   (bounded {{n_icmp}} ICMP echo packets -> {{TARGET}})")
        sys.exit(2)
    print(f"\\n[ICMP_FLOOD] Sending {{n_icmp}} bounded ICMP Echo Request packets (40 pps) -> {{TARGET}}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    payload = b"XRLIDS_ICMP_" + (b"I" * 44)
    sent = 0
    try:
        for seq in range(1, n_icmp + 1):
            hdr0 = struct.pack("!BBHHH", 8, 0, 0, 0x1234, seq)
            csum = _checksum(hdr0 + payload)
            pkt = struct.pack("!BBHHH", 8, 0, csum, 0x1234, seq) + payload
            sock.sendto(pkt, (TARGET, 0))
            sent += 1
            time.sleep(0.02)
    finally:
        sock.close()
    print(f"  Summary: {{sent}}/{{n_icmp}} bounded ICMP Echo Request packets transmitted.")

if MODE == "benign": benign()
elif MODE in ("scan", "port_scan"): port_scan()
elif MODE in ("ml", "ml_dos", "ml_http_dos"): ml_dos()
elif MODE in ("udp", "udp_flood"): udp_flood()
elif MODE in ("syn", "syn_flood"): syn_flood()
elif MODE in ("icmp", "icmp_flood"): icmp_flood()
elif MODE in ("ddos", "ddos_flood", "flood"): ddos()
elif MODE == "full":
    benign(); port_scan(); ml_dos(); udp_flood()
else:
    print(f"Unknown mode '{{MODE}}'. Use: benign | scan | ml_dos | udp_flood | syn_flood | icmp_flood | ddos | full")
    sys.exit(1)
print("\\nCompleted at", datetime.datetime.now(datetime.timezone.utc).isoformat())
'''
    return code.encode("utf-8")


class LocalDemoTargetServer:
    """Bounded local TCP (HTTP) + UDP sink bound strictly to a local/private IP."""

    def __init__(self, bind_ip: str, port: int) -> None:
        self.bind_ip = bind_ip
        self.port = port
        self._stop = threading.Event()
        self._tcp_sock: socket.socket | None = None
        self._udp_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> bool:
        """Start local TCP + UDP listeners; return False if port is already bound externally."""
        try:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((self.bind_ip, self.port))
            tcp.listen(128)
            tcp.settimeout(0.4)
            self._tcp_sock = tcp
            bound_port = int(tcp.getsockname()[1])
            self.port = bound_port

            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind((self.bind_ip, bound_port))
            udp.settimeout(0.4)
            self._udp_sock = udp
        except OSError:
            self.stop()
            return False

        t_tcp = threading.Thread(target=self._accept_tcp, name="demo-tcp-sink", daemon=True)
        t_udp = threading.Thread(target=self._drain_udp, name="demo-udp-sink", daemon=True)
        t_tcp.start()
        t_udp.start()
        self._threads = [t_tcp, t_udp]
        return True

    def _handle_tcp_client(self, conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(15.0)
        try:
            peer_ip, peer_port = conn.getpeername()[:2]
            srv_ip, srv_port = conn.getsockname()[:2]
            req = conn.recv(4096)
            if not req:
                return
            req_line = req.splitlines()[0].decode("latin1", errors="replace") if req else ""
            try:
                repo_root = Path(__file__).resolve().parents[2]
                audit_dir = repo_root / "results" / "audits"
                audit_dir.mkdir(parents=True, exist_ok=True)
                rec = {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "peer_ip": peer_ip,
                    "peer_port": peer_port,
                    "server_ip": srv_ip,
                    "server_port": srv_port,
                    "request_line": req_line,
                }
                with open(audit_dir / "listener_connections.jsonl", "a", encoding="utf-8") as lf:
                    lf.write(json.dumps(rec) + "\n")
                if not str(peer_ip).startswith("127.") and peer_ip != detect_outbound_lan_ip():
                    print(f"  [EXTERNAL PEER] {rec['timestamp']} | {peer_ip}:{peer_port} -> {srv_ip}:{srv_port} | {req_line}")
            except Exception:
                pass
            if b"GET /test.py" in req or b"GET /client.py" in req:
                srv_ip = conn.getsockname()[0]
                if not srv_ip or srv_ip == "0.0.0.0":
                    srv_ip = detect_outbound_lan_ip()
                body = _build_zero_install_client_script(srv_ip, self.port)
                hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/x-python; charset=utf-8\r\n"
                    + f"Content-Length: {len(body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                conn.sendall(hdr + body)
                return
            if b"/benign" in req:
                # Send normal multi-chunk HTTP response and close cleanly
                mid = len(_BENIGN_HTTP_RESPONSE) // 2
                conn.sendall(_BENIGN_HTTP_RESPONSE[:mid])
                time.sleep(0.002)
                conn.sendall(_BENIGN_HTTP_RESPONSE[mid:])
                return

            # Default /ml-slow-dos or /ddos: send calibrated HTTP/1.1 response & hold until client FIN
            conn.sendall(_ML_DOS_HTTP_RESPONSE)
            while not self._stop.is_set():
                try:
                    more = conn.recv(1024)
                    if not more:
                        break
                except socket.timeout:
                    break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _accept_tcp(self) -> None:
        assert self._tcp_sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp_client, args=(conn,), daemon=True).start()

    def _drain_udp(self) -> None:
        assert self._udp_sock is not None
        while not self._stop.is_set():
            try:
                self._udp_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        for s in (self._tcp_sock, self._udp_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=1.5)


def run_benign_http(target_ip: str, port: int, flows: int = 4) -> int:
    """Send normal quick HTTP GET requests -> triggers BENIGN + DQN ALLOW."""
    n = max(1, min(flows, 20))
    completed = 0
    for i in range(n):
        req = (
            f"GET /benign?page={i} HTTP/1.1\r\n"
            f"Host: {target_ip}:{port}\r\n"
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) DemoBrowser/1.0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(3.0)
        try:
            s.connect((target_ip, port))
            s.sendall(req)
            while s.recv(4096):
                pass
            completed += 1
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(0.08)
    return completed


def run_ml_udp_dos_burst(target_ip: str, port: int, flows: int = 3) -> int:
    """Send calibrated 40-packet UDP bursts (triggers mid-flow ML detection + DQN RATE_LIMIT/ISOLATE)."""
    n_flows = max(1, min(flows, 15))
    # On loopback (MTU 65536), 4172B payload stays single-packet; on LAN MTU 1500, cap payload to 1440B
    is_loopback = target_ip.startswith("127.")
    big_payload = 4172 if is_loopback else 1440
    med_payload = 1552 if is_loopback else 1200
    pattern = [36, 36, big_payload, 36, med_payload] * 8  # 40 packets -> 2 instant snapshots!
    total_sent = 0

    for _ in range(n_flows):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for sz in pattern:
                payload = b"XRLIDS_ML_" + (b"U" * max(0, sz - 10))
                sock.sendto(payload[:sz], (target_ip, port))
                total_sent += 1
                time.sleep(0.0025)
        except OSError:
            pass
        finally:
            sock.close()
        time.sleep(0.05)
    return total_sent


def run_ml_http_dos(target_ip: str, port: int, flows: int = 6, hold_seconds: float = 6.2) -> int:
    """Send Slow/Keep-Alive HTTP DoS flows -> Unified XGBoost ~0.94 ATTACK + DQN ISOLATE."""
    n = max(1, min(flows, 25))
    hold = max(5.2, min(hold_seconds, 12.0))
    ok_count = 0
    lock = threading.Lock()

    def _worker(idx: int) -> None:
        nonlocal ok_count
        req = (
            f"GET /ml-slow-dos?session={idx} HTTP/1.1\r\n"
            f"Host: {target_ip}:{port}\r\n"
            "User-Agent: XRL-IDARS-SlowHTTPValidator/1.0\r\n"
            "Accept: text/html,*/*;q=0.8\r\n"
            "Connection: keep-alive\r\n"
            + "X-Pad: " + ("x" * 105) + "\r\n\r\n"
        ).encode("ascii")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(hold + 4.0)
        try:
            sock.connect((target_ip, port))
            sock.sendall(req)
            recvd = 0
            while recvd < len(_ML_DOS_HTTP_RESPONSE):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                recvd += len(chunk)
            time.sleep(hold)
            with lock:
                ok_count += 1
        except OSError:
            pass
        finally:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    threads = []
    for i in range(n):
        t = threading.Thread(target=_worker, args=(i + 1,), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(0.18)
    for t in threads:
        t.join(timeout=hold + 5.0)
    return ok_count


def run_ddos_multi_vector(target_ip: str, port: int, tcp_flows: int = 50, udp_packets: int = 320) -> tuple[int, int]:
    """Bounded multi-flow TCP connection burst + multi-port UDP burst -> HYBRID / RULE-DDOS-FLOOD + DQN ISOLATE."""
    n_tcp = max(15, min(tcp_flows, MAX_FLOWS_HARD_CAP))
    n_udp = max(60, min(udp_packets, MAX_UDP_PACKETS_HARD_CAP))

    payload = (
        f"GET /?ddos_burst=1 HTTP/1.1\r\nHost: {target_ip}:{port}\r\n"
        "User-Agent: XRL-IDARS-DemoFlood/1.0\r\nConnection: close\r\n\r\n"
    ).encode("ascii")

    def _one_tcp(_i: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            s.connect((target_ip, port))
            s.sendall(payload)
            return True
        except OSError:
            return False
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        tcp_ok = sum(1 for ok in pool.map(_one_tcp, range(n_tcp)) if ok)

    sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(18)]
    udp_sent = 0
    udp_data = b"XRLIDS_DDOS_UDP_" + (b"D" * 496)
    try:
        for i in range(n_udp):
            try:
                sockets[i % len(sockets)].sendto(udp_data, (target_ip, port))
                udp_sent += 1
            except OSError:
                pass
            if i % 30 == 0:
                time.sleep(0.002)
    finally:
        for s in sockets:
            s.close()

    return tcp_ok, udp_sent


def run_port_scan(target_ip: str) -> int:
    """Bounded 20-port vertical TCP scan -> RULE-PORT-SCAN-MULTI-FLOW + DQN RATE_LIMIT/ISOLATE."""
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9090, 9999]

    def _probe(p: int) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect_ex((target_ip, p))
        except OSError:
            pass
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(_probe, ports))
    return len(ports)


def run_syn_flood(target_ip: str, port: int, count: int = 60, raw: bool = False, iface: str | None = None) -> int:
    """Bounded TCP SYN burst (raw Scapy half-open SYNs if --raw & root, else multi-port connect burst)."""
    n = max(20, min(count, MAX_FLOWS_HARD_CAP))
    if raw:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise PermissionError("--raw Scapy SYN injection requires sudo / root privileges.")
        from scapy.all import IP, TCP, conf, send  # type: ignore[import-untyped]

        pkts = [
            IP(dst=target_ip) / TCP(sport=42000 + (i % 5000), dport=port, flags="S", seq=1000 + i * 64)
            for i in range(n)
        ]
        kwargs: dict[str, Any] = {"verbose": False}
        if target_ip.startswith("127."):
            conf.L3socket = conf.L3socket6 if False else conf.L3RawSocket
        elif iface and iface not in ("auto", "any"):
            kwargs["iface"] = iface
        send(pkts, **kwargs)
        return len(pkts)

    # Unprivileged fallback: rapid SYN attempts to an unopened high port (9998) so connections don't complete
    closed_port = port - 1 if port > 1025 else 9998
    def _syn_attempt(_i: int) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.15)
        try:
            s.connect_ex((target_ip, closed_port))
        except OSError:
            pass
        finally:
            s.close()

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        list(pool.map(_syn_attempt, range(n)))
    return n


def fetch_dashboard_scorecard(dashboard_url: str = "http://127.0.0.1:8000") -> dict[str, Any] | None:
    """Query local XRL-IDARS /api/demo/status bypassing any HTTP proxy env vars."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{dashboard_url.rstrip('/')}/api/demo/status", timeout=2.5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def print_scorecard(snap: dict[str, Any] | None) -> None:
    """Display live detection & RL policy summary fetched from XRL-IDARS console."""
    print("\n" + "=" * 78)
    print("  XRL-IDARS LIVE CONSOLE VERIFICATION SCORECARD")
    print("=" * 78)
    if not snap:
        print("  [!] Dashboard not reachable at http://127.0.0.1:8000 (or not started yet).")
        print("      Start it first in Terminal 1:  sudo ./run.sh live 8000")
        print("=" * 78)
        return

    status = snap.get("capture_status", "UNKNOWN")
    mode = snap.get("mode", "UNKNOWN")
    iface = snap.get("interface") or "any"
    engine = snap.get("detection_engine", "hybrid")
    pkts = snap.get("packets_captured", 0)
    flows = snap.get("flows_analyzed", 0)
    threats = snap.get("threats_detected", 0)

    print(f"  Capture Status : {status}  |  Mode: {mode}  |  Interface: {iface}  |  Engine: {engine.upper()}")
    print(f"  Live Counters  : {pkts:,} packets sniffed  |  {flows:,} flows analysed  |  {threats:,} threats flagged")

    if status != "RUNNING" or "LIVE" not in str(mode).upper():
        print("  [!] WARNING: Console is not actively sniffing live wire packets!")
        print("      Run `sudo ./run.sh live 8000` OR click '▶ Start Monitoring' in Live Network Capture mode.")

    detections = snap.get("recent_detections") or []
    attacks = [d for d in detections if d.get("verdict") == "ATTACK" or d.get("is_alert")]
    benigns = [d for d in detections if d.get("verdict") == "BENIGN" and not d.get("is_alert")]

    if benigns:
        b = benigns[-1]
        print(
            f"  Latest Benign  : Flow #{b.get('flow_id')} ({b.get('src_endpoint')} -> {b.get('dst_endpoint')}) "
            f"| XGB={b.get('xgb_score', b.get('attack_score', 0.0)):.4f} | DQN={b.get('dqn_action')} -> {b.get('enforced_action')}"
        )

    if attacks:
        print("  Recent Flagged Attacks & RL Decisions:")
        for a in attacks[-5:]:
            rules = ",".join(a.get("rule_matches") or []) or "ML-Behavioral"
            ovr = f" [SAFETY OVERRIDE: {a.get('override_reason')}]" if a.get("safety_override") else ""
            print(
                f"    • Flow #{a.get('flow_id'):<4} [{a.get('detection_source', 'HYBRID'):<7}] "
                f"XGB={float(a.get('xgb_score') or a.get('attack_score') or 0.0):.4f} "
                f"Rules={rules:<24} | DQN={str(a.get('dqn_action')):<10} -> Enforced={a.get('enforced_action')}{ovr}"
            )
    print("=" * 78)


def print_physical_evidence_report() -> int:
    """Print verifiable 9-stage physical EXTERNAL_WIFI evidence recorded on Laptop 1."""
    repo_root = Path(__file__).resolve().parents[2]
    val_log = repo_root / "results" / "audits" / "live_physical_validation.jsonl"
    conn_log = repo_root / "results" / "audits" / "listener_connections.jsonl"

    print("=" * 80)
    print("  XRL-IDARS — PHYSICAL TWO-LAPTOP VALIDATION EVIDENCE REPORT")
    print("=" * 80)

    for rel in (
        "models/xgboost/xgboost_unified.json",
        "models/unified/preprocessor.joblib",
        "models/rf/random_forest_unified.joblib",
        "models/dqn/dqn_4action_best.pt",
    ):
        p = repo_root / rel
        if p.exists():
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            print(f"  Artifact: {rel:<40} | SHA-256: {sha[:16]}... ({p.stat().st_size:,} B)")

    print("-" * 80)
    local_ip = detect_outbound_lan_ip()
    ext_conns = []
    if conn_log.exists():
        for line in conn_log.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if not str(r.get("peer_ip", "")).startswith("127.") and r.get("peer_ip") != local_ip:
                ext_conns.append(r)

    ext_flows = []
    if val_log.exists():
        for line in val_log.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            if r.get("capture_provenance") == "EXTERNAL_WIFI" and r.get("dst_endpoint", "").endswith(":9999"):
                ext_flows.append(r)

    if not ext_flows and not ext_conns:
        print("  STATUS: NO PHYSICAL SECOND-LAPTOP TRAFFIC RECORDED YET.")
        print("  (Simulator, PCAP, and loopback flows are strictly excluded from physical Laptop-2 evidence.)")
        print("=" * 80)
        return 1

    peer_ips = sorted({c.get("peer_ip") for c in ext_conns} | {f.get("source_ip") for f in ext_flows})
    print(f"  Observed Physical Laptop-2 Source IP(s) : {peer_ips}")
    print(f"  Listener Application Connections        : {len(ext_conns)}")
    print(f"  External Wi-Fi Flows on Port 9999       : {len(ext_flows)}")
    for fl in ext_flows[-10:]:
        print(
            f"  • [{fl.get('timestamp')}] Flow #{fl.get('flow_id')} ({fl.get('capture_provenance')}/{fl.get('capture_iface')}) "
            f"{fl.get('src_endpoint')} -> {fl.get('dst_endpoint')} | pkts={fl.get('packet_count')} "
            f"| XGB={fl.get('xgb_score')} RF={fl.get('rf_score')} Rules={fl.get('rule_matches')} "
            f"| State={fl.get('causal_state_6d')} | Q={fl.get('dqn_q_values')} "
            f"| DQN={fl.get('dqn_action')} -> Gate={fl.get('safety_gate_decision')} ({fl.get('execution_mode')})"
        )
    print("=" * 80)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe, bounded live wire (lo & wlo1) ML + RL demonstration testing tool for XRL-IDARS."
    )
    parser.add_argument(
        "--target",
        default="lo",
        help="Target interface/IP: 'lo' (127.0.0.1), 'wlo1' (local Wi-Fi IP), or private LAN defender IP (default: lo)",
    )
    parser.add_argument(
        "--profile",
        choices=["full_demo", "benign", "ml_http_dos", "ml_udp_dos", "ddos_flood", "syn_flood", "port_scan"],
        default="full_demo",
        help="Traffic profile to run (default: full_demo runs Benign + PortScan + ML-UDP + ML-HTTP + DDoS)",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_DEMO_PORT, help=f"Demo target port (default: {DEFAULT_DEMO_PORT})")
    parser.add_argument("--flows", type=int, default=None, help="Optional flow count override (bounded)")
    parser.add_argument("--hold", type=float, default=6.2, help="Hold seconds for ml_http_dos keep-alive (default: 6.2s)")
    parser.add_argument("--raw", action="store_true", help="Use raw Scapy half-open SYN frames in syn_flood (needs sudo)")
    parser.add_argument(
        "--listen-only",
        action="store_true",
        help="Run ONLY the local port 9999 HTTP/UDP target listener on this defender laptop (for 2-laptop wlo1 testing)",
    )
    parser.add_argument(
        "--bind-host",
        default=None,
        help="Optional bind IPv4 address for --listen-only mode (default: 0.0.0.0 so any active Wi-Fi/LAN IP works)",
    )
    parser.add_argument(
        "--evidence-report",
        action="store_true",
        help="Print verified physical EXTERNAL_WIFI Laptop-2 evidence from results/audits/",
    )
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8000", help="Dashboard URL for live scorecard check")
    args = parser.parse_args(argv)

    if args.evidence_report:
        return print_physical_evidence_report()

    local_lan_ip = detect_outbound_lan_ip()

    if args.listen_only:
        try:
            bind_ip = resolve_listen_bind_host(args.bind_host, port=args.port)
        except ValueError as exc:
            print(f"\n[ERROR] {exc}", file=sys.stderr)
            return 1
        srv = LocalDemoTargetServer(bind_ip=bind_ip, port=args.port)
        if not srv.start():
            print(f"[ERROR] Could not bind listener on {bind_ip}:{args.port} (port already in use).", file=sys.stderr)
            return 1
        host_mdns = f"{socket.gethostname()}.local"
        listen_port = srv.port
        current_ip = local_lan_ip if bind_ip == "0.0.0.0" else bind_ip
        print("=" * 78)
        print("  XRL-IDARS Defender Listener Active (Physical 2-Laptop Wi-Fi Validation)")
        print(f"  Bound Socket                   : {bind_ip}:{listen_port} (TCP HTTP + UDP)")
        print(f"  Current Laptop-1 Wi-Fi IP      : {current_ip}:{listen_port} (Primary Numeric Address)")
        print(f"  Optional mDNS Candidate        : {host_mdns}:{listen_port} (Verify on Laptop 2; use IP if blocked)")
        print("-" * 78)
        print("  ON PHYSICAL LAPTOP 2 (Run benign, scan, and ml_dos individually):")
        print(f"    1. Retrieve client : curl -sS http://{current_ip}:{listen_port}/test.py -o xrl_test.py")
        print("    2. Benign control  : python3 xrl_test.py benign")
        print("    3. Port scan       : python3 xrl_test.py scan")
        print("    4. XGBoost ML DoS  : python3 xrl_test.py ml_dos")
        print("    (On Windows, use `curl.exe` and `python` instead of `curl` and `python3`.)")
        print("  Press Ctrl+C to stop listener.")
        print("=" * 78)
        try:
            while True:
                time.sleep(2.0)
                if bind_ip == "0.0.0.0":
                    new_ip = detect_outbound_lan_ip()
                    if new_ip != current_ip:
                        current_ip = new_ip
                        print(f"\n[Wi-Fi Changed!] Updated Defender IP -> {current_ip}:{args.port}")
                        print(f"  Linux/macOS : curl -s http://{current_ip}:{args.port}/test.py | python3 - full")
                        print(f"  Windows     : curl.exe -s http://{current_ip}:{args.port}/test.py | python - full")
        except KeyboardInterrupt:
            print("\nStopping listener...")
        finally:
            srv.stop()
        return 0

    try:
        target_ip = validate_live_demo_target(args.target, args.port)
    except ValueError as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        return 1

    is_local_target = target_ip in {"127.0.0.1", local_lan_ip}

    # Auto-start local target listener when testing against this machine's lo or wlo1 IP
    local_srv: LocalDemoTargetServer | None = None
    if is_local_target:
        local_srv = LocalDemoTargetServer(bind_ip=target_ip, port=args.port)
        local_srv.start()

    print("=" * 78)
    print("  XRL-IDARS — Live Wire (lo & wlo1) ML + RL Demonstration Harness")
    print(f"  Target Endpoint : {target_ip}:{args.port} ({'local host' if is_local_target else 'LAN peer'})")
    print(f"  Selected Profile: {args.profile.upper()}")
    if target_ip == local_lan_ip and target_ip != "127.0.0.1":
        print("  [Note] Targeting own wlo1 IP: Dueling DQN will propose ISOLATE and Safety Shield")
        print("         will demonstrate CRITICAL_HOST_EXEMPTION (downgrading ISOLATE -> ALERT)!")
    elif target_ip == "127.0.0.1":
        print("  [Note] Targeting lo (127.0.0.1): Unified XGBoost + Rules + TreeSHAP + Dueling DQN")
        print("         will demonstrate full ALLOW -> RATE_LIMIT -> ISOLATE escalation!")
    print("=" * 78)

    try:
        p = args.profile
        if p in ("benign", "full_demo"):
            print("\n[Stage 1] Sending Benign HTTP Browsing Flows (expect BENIGN + DQN ALLOW)...")
            n_ok = run_benign_http(target_ip, args.port, flows=args.flows or 3)
            print(f"          Completed {n_ok} normal HTTP GET flows.")

        if p in ("port_scan", "full_demo"):
            print("\n[Stage 2] Running Multi-Port Reconnaissance Sweep (expect RULE-PORT-SCAN-MULTI-FLOW + RL)...")
            n_ports = run_port_scan(target_ip)
            print(f"          Probed {n_ports} distinct TCP ports.")

        if p in ("ml_udp_dos", "full_demo"):
            print("\n[Stage 3] Sending Asymmetric UDP Burst (expect ML XGBoost/RF Mid-Flow Alert + DQN RATE_LIMIT)...")
            n_pkts = run_ml_udp_dos_burst(target_ip, args.port, flows=args.flows or 2)
            print(f"          Sent {n_pkts} calibrated UDP wire datagrams.")

        if p in ("ml_http_dos", "full_demo"):
            hold_s = args.hold
            n_http = args.flows or 5
            print(
                f"\n[Stage 4] Running Application-Layer Slow/Keep-Alive HTTP DoS "
                f"({n_http} flows, {hold_s:.1f}s hold -> expect Unified XGBoost ~0.94 ATTACK + DQN ISOLATE)..."
            )
            n_done = run_ml_http_dos(target_ip, args.port, flows=n_http, hold_seconds=hold_s)
            print(f"          Completed {n_done} real OS TCP HTTP DoS flows.")

        if p in ("ddos_flood", "full_demo"):
            print("\n[Stage 5] Launching Multi-Vector DDoS Burst (TCP HTTP Flood + Multi-Port UDP Flood)...")
            tcp_ok, udp_ok = run_ddos_multi_vector(
                target_ip,
                args.port,
                tcp_flows=args.flows or 45,
                udp_packets=300,
            )
            print(f"          Sent {tcp_ok} rapid TCP flood flows + {udp_ok} multi-port UDP datagrams.")

        if p == "syn_flood":
            print(f"\n[SYN Flood] Sending bounded TCP SYN burst (raw={args.raw})...")
            sent_syn = run_syn_flood(target_ip, args.port, count=args.flows or 60, raw=args.raw, iface=args.target)
            print(f"            Sent {sent_syn} TCP SYN probe attempts.")

        # Give capture worker ~0.6s to flush final packets into LIVE_SESSION snapshot
        time.sleep(0.6)
        if is_local_target:
            print_scorecard(fetch_dashboard_scorecard(args.dashboard_url))
    finally:
        if local_srv is not None:
            local_srv.stop()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
