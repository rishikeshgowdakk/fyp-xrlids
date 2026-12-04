"""PacketCaptureService abstraction for Phase 3 live network validation.

Provides an observational capture foundation supporting:
1. Pure-Python Linux raw packet sockets (AF_PACKET) when CAP_NET_RAW is available.
2. PCAP file streaming replay (via xrlids.demo.pcap.PcapReader).
3. Synthetic in-memory packet generator for regression tests and lab validation.
4. Optional Scapy backend if installed in the environment.

Strict Invariants:
- OBSERVATIONAL ONLY: Never injects, modifies, drops, or reroutes traffic.
- Never crashes on malformed packets; logs malformed frames and increments error counters.
- Clean permission detection with explicit failure reporting.
"""

from __future__ import annotations

import ctypes
import logging
import os
import queue
import socket
import select
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Generator, Iterable, Iterator, Sequence

from xrlids.demo.pcap import PacketInfo, PcapReader, parse_packet_bytes

logger = logging.getLogger(__name__)


def _detect_local_ipv4() -> str:
    """Detect the host's active outbound LAN IPv4 address without transmitting packets."""
    for probe in (("8.8.8.8", 80), ("192.168.1.1", 80), ("10.0.0.1", 80)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(probe)
                ip = str(s.getsockname()[0])
                if ip and not ip.startswith("127."):
                    return ip
        except OSError:
            continue
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = str(info[4][0])
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
    except OSError:
        pass
    return "127.0.0.1"


def _is_windows_admin() -> bool:
    """Return True if running with Administrator privileges on Windows."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


@dataclass
class CaptureConfig:
    """Configuration options for packet capture service."""

    interface: str | None = None
    bpf_filter: str | None = None
    buffer_size: int = 65536
    snaplen: int = 65535
    promiscuous: bool = False
    timeout_s: float = 1.0
    max_packets: int | None = None


@dataclass
class CaptureStats:
    """Runtime observability counters for packet capture."""

    packets_captured: int = 0
    bytes_captured: int = 0
    packets_dropped: int = 0
    malformed_packets: int = 0
    errors: int = 0
    start_time: float = 0.0
    stop_time: float = 0.0

    @property
    def duration_s(self) -> float:
        if self.start_time <= 0:
            return 0.0
        end = self.stop_time if self.stop_time > 0 else time.time()
        return max(0.0, end - self.start_time)

    @property
    def packets_per_second(self) -> float:
        dur = self.duration_s
        return float(self.packets_captured / dur) if dur > 0 else 0.0

    def to_dict(self) -> dict[str, float | int]:
        return {
            "packets_captured": self.packets_captured,
            "bytes_captured": self.bytes_captured,
            "packets_dropped": self.packets_dropped,
            "malformed_packets": self.malformed_packets,
            "errors": self.errors,
            "duration_s": round(self.duration_s, 4),
            "packets_per_second": round(self.packets_per_second, 2),
        }


class PacketCaptureService:
    """Thread-safe observational packet capture service."""

    def __init__(
        self,
        config: CaptureConfig | None = None,
        *,
        pcap_path: str | Path | None = None,
        synthetic_stream: Iterable[PacketInfo] | None = None,
        raw_packet_callback: Callable[[bytes, float], None] | None = None,
    ) -> None:
        self.config = config or CaptureConfig()
        self.pcap_path = Path(pcap_path) if pcap_path else None
        self.synthetic_stream = synthetic_stream
        self.raw_packet_callback = raw_packet_callback
        self.stats = CaptureStats()
        self._running = False
        self._stop_event = threading.Event()
        self._raw_socket: socket.socket | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    @staticmethod
    def check_permissions() -> bool:
        """Check whether the current process has raw packet capture privileges (Linux/Windows/macOS)."""
        if sys.platform == "win32":
            return _is_windows_admin()
        if hasattr(socket, "AF_PACKET"):
            try:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                s.close()
                return True
            except (PermissionError, OSError, AttributeError):
                return False
        # macOS / BSD fallback (BPF requires root)
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def stream_packets(self) -> Generator[PacketInfo, None, None]:
        """Stream parsed PacketInfo objects from the configured source."""
        self._running = True
        self._stop_event.clear()
        self.stats.start_time = time.time()

        try:
            if self.synthetic_stream is not None:
                yield from self._stream_synthetic()
            elif self.pcap_path is not None:
                yield from self._stream_pcap()
            else:
                yield from self._stream_live_socket()
        finally:
            self._running = False
            self.stats.stop_time = time.time()
            self._close_socket()

    def _stream_synthetic(self) -> Generator[PacketInfo, None, None]:
        """Stream from in-memory synthetic generator."""
        assert self.synthetic_stream is not None
        for pkt in self.synthetic_stream:
            if self._stop_event.is_set():
                break
            if self.config.max_packets and self.stats.packets_captured >= self.config.max_packets:
                break
            self.stats.packets_captured += 1
            self.stats.bytes_captured += pkt.packet_length
            yield pkt if pkt.capture_iface else replace(pkt, capture_iface="simulator")

    def _stream_pcap(self) -> Generator[PacketInfo, None, None]:
        """Stream from recorded PCAP file."""
        assert self.pcap_path is not None
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")

        reader = PcapReader(self.pcap_path)
        for pkt in reader.read_packets():
            if self._stop_event.is_set():
                break
            if self.config.max_packets and self.stats.packets_captured >= self.config.max_packets:
                break
            self.stats.packets_captured += 1
            self.stats.bytes_captured += pkt.packet_length
            yield pkt if pkt.capture_iface else replace(pkt, capture_iface="pcap")

    def _stream_live_socket(self) -> Generator[PacketInfo, None, None]:
        """Stream from live OS network interface (Linux AF_PACKET, Windows Npcap/SIO_RCVALL, macOS Scapy)."""
        if not self.check_permissions():
            if sys.platform == "win32":
                raise PermissionError(
                    "Live network packet capture on Windows requires Administrator privileges "
                    "(run PowerShell as Administrator; install Npcap for full L2 capture, or native SIO_RCVALL is used)."
                )
            raise PermissionError(
                "Live network packet capture requires raw socket privileges (CAP_NET_RAW / root). "
                "For unprivileged testing, provide pcap_path or synthetic_stream."
            )

        if sys.platform == "win32" or not hasattr(socket, "AF_PACKET"):
            yield from self._stream_live_cross_platform()
            return

        # Linux native ETH_P_ALL = 0x0003
        self._raw_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        self._raw_socket.setblocking(False)

        if self.config.interface and self.config.interface != "any":
            try:
                self._raw_socket.bind((self.config.interface, 0))
            except OSError as err:
                self._close_socket()
                raise OSError(f"Failed to bind raw socket to interface '{self.config.interface}': {err}") from err

        while not self._stop_event.is_set():
            if self.config.max_packets and self.stats.packets_captured >= self.config.max_packets:
                break

            sock = self._raw_socket
            if sock is None or self._stop_event.is_set():
                break

            # Poll socket with select
            try:
                readable, _, _ = select.select([sock], [], [], self.config.timeout_s)
            except (ValueError, TypeError, OSError):
                break

            if not readable or self._stop_event.is_set():
                continue

            try:
                sock = self._raw_socket
                if sock is None or self._stop_event.is_set():
                    break
                raw_data, addr = sock.recvfrom(self.config.snaplen)
            except (BlockingIOError, InterruptedError):
                continue
            except (OSError, AttributeError) as err:
                if self._stop_event.is_set():
                    break
                self.stats.errors += 1
                logger.error("Error reading raw socket: %s", err)
                break

            # On Linux AF_PACKET, loopback ('lo') delivers every packet twice (PACKET_OUTGOING=4 + HOST=0).
            # Drop the outgoing duplicate on 'lo' while keeping all Wi-Fi/Ethernet frames intact.
            ifname = addr[0] if isinstance(addr, tuple) and len(addr) >= 1 else ""
            pkttype = addr[2] if isinstance(addr, tuple) and len(addr) >= 3 else 0
            if ifname == "lo" and pkttype == getattr(socket, "PACKET_OUTGOING", 4):
                continue

            ts = time.time()
            if self.raw_packet_callback is not None and ifname != "lo":
                try:
                    # Passive observer hook: the callback receives the raw
                    # frame before parsing and must never send or mutate traffic.
                    self.raw_packet_callback(raw_data, ts)
                except Exception:  # pragma: no cover - observer must not kill capture
                    logger.debug("Raw packet observer failed", exc_info=True)

            eff_iface = ifname or (
                self.config.interface
                if self.config.interface and self.config.interface != "any"
                else ""
            )
            pkt_info = parse_packet_bytes(raw_data, ts, capture_iface=eff_iface)
            if pkt_info is None:
                self.stats.malformed_packets += 1
                continue

            # Optional BPF/filter check (IP/port filter)
            if self.config.bpf_filter and not self._matches_filter(pkt_info, self.config.bpf_filter):
                continue

            self.stats.packets_captured += 1
            self.stats.bytes_captured += pkt_info.packet_length
            yield pkt_info

    def _stream_live_cross_platform(self) -> Generator[PacketInfo, None, None]:
        """Cross-platform live capture for Windows (Npcap/Scapy or native SIO_RCVALL) and macOS."""
        # 1. Prefer Scapy AsyncSniffer (Npcap on Windows, BPF on macOS) for full L2 Ethernet frames
        try:
            from scapy.all import AsyncSniffer  # type: ignore

            pkt_q: "queue.Queue[tuple[bytes, float]]" = queue.Queue(maxsize=4096)

            def _on_scapy_pkt(pkt: object) -> None:
                if self._stop_event.is_set():
                    return
                try:
                    raw_bytes = bytes(pkt)  # type: ignore[arg-type]
                    pkt_q.put_nowait((raw_bytes, time.time()))
                except queue.Full:
                    self.stats.packets_dropped += 1
                except Exception:
                    self.stats.errors += 1

            iface = self.config.interface if (self.config.interface and self.config.interface != "any") else None
            sniffer = AsyncSniffer(iface=iface, prn=_on_scapy_pkt, store=False)
            sniffer.start()
            try:
                while not self._stop_event.is_set():
                    if self.config.max_packets and self.stats.packets_captured >= self.config.max_packets:
                        break
                    try:
                        raw_data, ts = pkt_q.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    if self.raw_packet_callback is not None:
                        try:
                            self.raw_packet_callback(raw_data, ts)
                        except Exception:
                            pass
                    xp_iface = (
                        self.config.interface
                        if self.config.interface and self.config.interface != "any"
                        else ""
                    )
                    pkt_info = parse_packet_bytes(raw_data, ts, capture_iface=xp_iface)
                    if pkt_info is None:
                        self.stats.malformed_packets += 1
                        continue
                    if self.config.bpf_filter and not self._matches_filter(pkt_info, self.config.bpf_filter):
                        continue
                    self.stats.packets_captured += 1
                    self.stats.bytes_captured += pkt_info.packet_length
                    yield pkt_info
                return
            finally:
                try:
                    sniffer.stop()
                except Exception:
                    pass
        except Exception as scapy_exc:
            if sys.platform != "win32":
                raise RuntimeError(f"Cross-platform Scapy capture failed: {scapy_exc}") from scapy_exc
            logger.info("Scapy/Npcap unavailable on Windows (%s); falling back to native WinSock SIO_RCVALL.", scapy_exc)

        # 2. Pure-Python Windows native AF_INET SIO_RCVALL fallback (zero external drivers required!)
        local_ip = _detect_local_ipv4()
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        self._raw_socket = sock
        sock.bind((local_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # type: ignore[attr-defined]
        sock.settimeout(0.25)
        eth_ipv4_prefix = b"\x00" * 12 + b"\x08\x00"
        try:
            while not self._stop_event.is_set():
                if self.config.max_packets and self.stats.packets_captured >= self.config.max_packets:
                    break
                try:
                    raw_ip, _ = sock.recvfrom(self.config.snaplen)
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    self.stats.errors += 1
                    break
                ts = time.time()
                raw_eth = eth_ipv4_prefix + raw_ip
                pkt_info = parse_packet_bytes(raw_eth, ts)
                if pkt_info is None:
                    self.stats.malformed_packets += 1
                    continue
                if self.config.bpf_filter and not self._matches_filter(pkt_info, self.config.bpf_filter):
                    continue
                self.stats.packets_captured += 1
                self.stats.bytes_captured += pkt_info.packet_length
                yield pkt_info
        finally:
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)  # type: ignore[attr-defined]
            except Exception:
                pass
            self._close_socket()

    def _matches_filter(self, pkt: PacketInfo, bpf_filter: str) -> bool:
        """Basic protocol and port filter matching."""
        tokens = bpf_filter.lower().split()
        if "tcp" in tokens and not pkt.is_tcp:
            return False
        if "udp" in tokens and pkt.protocol != 17:
            return False
        if "port" in tokens:
            try:
                idx = tokens.index("port")
                target_port = int(tokens[idx + 1])
                if pkt.src_port != target_port and pkt.dst_port != target_port:
                    return False
            except (IndexError, ValueError):
                pass
        return True

    def stop(self) -> None:
        """Signal the capture service to gracefully terminate."""
        self._stop_event.set()
        self._running = False
        self._close_socket()

    def _close_socket(self) -> None:
        """Safely close open raw socket."""
        if self._raw_socket is not None:
            try:
                self._raw_socket.close()
            except Exception:
                pass
            self._raw_socket = None
