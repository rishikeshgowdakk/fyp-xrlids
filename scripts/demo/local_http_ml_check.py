#!/usr/bin/env python3
"""Strictly-Localhost Defensive HTTP Keep-Alive Validation Harness for XRL-IDARS.

Spins up a temporary in-process HTTP/1.1 server bound ONLY to 127.0.0.1 and sends
real OS TCP/HTTP keep-alive sessions to itself so XRL-IDARS's Live Network Capture
can be validated on genuine single-flow application-layer traffic (triggering
Unified XGBoost directly on live OS packets without PCAP replay).

Safety invariant: Strictly restricted to 127.0.0.1 (loopback). Cannot target any
external or remote host.
"""

from __future__ import annotations

import argparse
import socket
import threading
import time

LOOPBACK_HOST = "127.0.0.1"

# Realistic single-segment HTTP/1.1 response (~875 bytes total, matching Apache/Ubuntu server)
_HTML_BODY = (
    b"<html><head><title>XRL-IDARS Local Benchmark</title></head><body>"
    + b"A" * 675
    + b"</body></html>"
)
_HTTP_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Server: XRL-IDARS-LocalTest/1.0\r\n"
    b"Content-Type: text/html\r\n"
    + f"Content-Length: {len(_HTML_BODY)}\r\n".encode("ascii")
    + b"Connection: keep-alive\r\n\r\n"
    + _HTML_BODY
)


def _handle_client(conn: socket.socket, stop_event: threading.Event) -> None:
    """Serve one single-segment HTTP/1.1 response and keep socket open until client FIN."""
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.settimeout(15.0)
    try:
        data = conn.recv(4096)
        if not data:
            return
        conn.sendall(_HTTP_RESPONSE)
        # Wait cleanly for client FIN (keep-alive hold)
        while not stop_event.is_set():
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


def _serve_loopback(srv_sock: socket.socket, stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            conn, _ = srv_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=_handle_client, args=(conn, stop_event), daemon=True)
        t.start()


def _run_keepalive_flow(port: int, hold_seconds: float, flow_idx: int) -> None:
    """Open one real OS TCP connection to 127.0.0.1:port, exchange HTTP, hold, and FIN-close."""
    req = (
        f"GET /benchmark?id={flow_idx} HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "User-Agent: XRL-IDARS-LocalValidator/1.0\r\n"
        "Accept: text/html,*/*;q=0.8\r\n"
        "Connection: keep-alive\r\n"
        "X-Padding: " + ("x" * 105) + "\r\n\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(hold_seconds + 5.0)
    try:
        sock.connect((LOOPBACK_HOST, port))
        sock.sendall(req)
        received = 0
        while received < len(_HTTP_RESPONSE):
            chunk = sock.recv(4096)
            if not chunk:
                break
            received += len(chunk)
        time.sleep(hold_seconds)
    except OSError:
        pass
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()


def run_local_http_validation(
    port: int = 8888,
    flows: int = 10,
    hold_seconds: float = 6.2,
    stagger_seconds: float = 0.3,
) -> None:
    """Start local 127.0.0.1 HTTP server, run real loopback HTTP flows, and shut down cleanly."""
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind((LOOPBACK_HOST, port))
    srv_sock.listen(64)
    srv_sock.settimeout(0.5)

    stop_event = threading.Event()
    srv_thread = threading.Thread(target=_serve_loopback, args=(srv_sock, stop_event), daemon=True)
    srv_thread.start()
    print(f"[XRL-IDARS] Local HTTP validation target listening on {LOOPBACK_HOST}:{port} (loopback only)")
    print(f"[XRL-IDARS] Running {flows} real HTTP keep-alive flows (hold={hold_seconds:.1f}s each)...")

    workers: list[threading.Thread] = []
    try:
        for i in range(1, flows + 1):
            t = threading.Thread(target=_run_keepalive_flow, args=(port, hold_seconds, i), daemon=True)
            t.start()
            workers.append(t)
            if i < flows:
                time.sleep(stagger_seconds)
        for t in workers:
            t.join(timeout=hold_seconds + 6.0)
    finally:
        stop_event.set()
        try:
            srv_sock.close()
        except OSError:
            pass
        srv_thread.join(timeout=2.0)
    print(f"[XRL-IDARS] Completed {flows} real local HTTP flows cleanly.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Strictly-localhost (127.0.0.1) HTTP keep-alive validation harness for XRL-IDARS ML detection."
    )
    parser.add_argument("--port", type=int, default=8888, help="Local TCP port on 127.0.0.1 (default: 8888)")
    parser.add_argument("--flows", type=int, default=10, help="Number of real local HTTP flows (default: 10)")
    parser.add_argument("--hold", type=float, default=6.2, help="Keep-alive hold duration in seconds (default: 6.2)")
    parser.add_argument("--stagger", type=float, default=0.3, help="Delay between starting flows in seconds")
    args = parser.parse_args()
    run_local_http_validation(
        port=args.port,
        flows=max(1, min(args.flows, 40)),
        hold_seconds=max(1.0, min(args.hold, 15.0)),
        stagger_seconds=max(0.05, min(args.stagger, 2.0)),
    )


if __name__ == "__main__":
    main()
