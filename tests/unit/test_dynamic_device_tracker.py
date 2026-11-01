"""Unit tests for dynamic WiFi and LAN device discovery in DeviceTracker."""

from __future__ import annotations

from pathlib import Path
import sys
import time
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from xrlids.live.devices import DeviceTracker, _read_neighbour_table, _read_arp_cache


def test_device_tracker_auto_detection():
    """Verify that from_system auto-detects network interface and broadcast IP."""
    tracker = DeviceTracker.from_system()
    assert tracker.interface is not None
    assert isinstance(tracker.interface, str)
    snap = tracker.snapshot()
    assert snap["scope"] == "passive-observed"
    assert "network" in snap
    assert "devices" in snap
    assert isinstance(snap["devices"], list)


def test_device_tracker_dynamic_refresh_adds_new_device():
    """Verify that newly connected devices in the kernel neighbour table are discovered dynamically."""
    tracker = DeviceTracker(
        interface="test0",
        local_ip="192.168.1.50",
        local_mac="00:11:22:33:44:55",
        gateway_ip="192.168.1.1",
        gateway_mac="aa:bb:cc:dd:ee:ff",
        broadcast_ip="192.168.1.255",
    )

    initial_snap = tracker.snapshot()
    initial_macs = {d["mac"] for d in initial_snap["devices"]}
    assert "00:11:22:33:44:55" in initial_macs
    assert "aa:bb:cc:dd:ee:ff" in initial_macs
    assert "12:34:56:78:9a:bc" not in initial_macs

    # Simulate a new device joining the WiFi network
    mock_neighbours = {
        "192.168.1.1": {"mac": "aa:bb:cc:dd:ee:ff", "state": "REACHABLE"},
        "192.168.1.50": {"mac": "00:11:22:33:44:55", "state": "REACHABLE"},
        "192.168.1.120": {"mac": "12:34:56:78:9a:bc", "state": "REACHABLE"},
    }

    with patch("xrlids.live.devices._read_neighbour_table", return_value=mock_neighbours):
        tracker.refresh_neighbours(force=True, probe=False)

    updated_snap = tracker.snapshot()
    updated_macs = {d["mac"] for d in updated_snap["devices"]}
    assert "12:34:56:78:9a:bc" in updated_macs

    new_device = next(d for d in updated_snap["devices"] if d["mac"] == "12:34:56:78:9a:bc")
    assert new_device["ip"] == "192.168.1.120"
    assert new_device["live_seen"] is True
    assert new_device["state"] == "reachable"
    assert new_device["age_s"] < 2.0


def test_read_neighbour_table_merging():
    """Verify that procfs and iproute2 sources are safely parsed and merged."""
    mock_proc_arp = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlo1\n"
        "192.168.1.100    0x1         0x0         00:00:00:00:00:00     *        wlo1\n"
    )
    mock_ip_neigh = (
        "192.168.1.1 dev wlo1 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        "192.168.1.105 dev wlo1 lladdr 12:22:33:44:55:66 STALE\n"
    )

    with patch("pathlib.Path.read_text", return_value=mock_proc_arp), patch(
        "xrlids.live.devices._read_command", return_value=mock_ip_neigh
    ):
        table = _read_neighbour_table("wlo1")
        arp = _read_arp_cache("wlo1")

    assert "192.168.1.1" in table
    assert table["192.168.1.1"]["mac"] == "aa:bb:cc:dd:ee:ff"
    assert table["192.168.1.1"]["state"] == "REACHABLE"

    assert "192.168.1.105" in table
    assert table["192.168.1.105"]["mac"] == "12:22:33:44:55:66"
    assert table["192.168.1.105"]["state"] == "STALE"

    # Incomplete ARP entry (00:00:00:00:00:00) should be excluded
    assert "192.168.1.100" not in table
    assert "192.168.1.100" not in arp


def test_dashboard_server_devices_refresh_endpoints():
    """Verify that GET /api/live/devices?refresh=true and POST /api/live/devices/refresh succeed."""
    import json
    import threading
    import urllib.request
    from dashboard.server import create_server

    server = create_server(port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. GET with refresh query parameter
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/live/devices?refresh=true", timeout=5) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["scope"] == "passive-observed"
            assert isinstance(data["devices"], list)

        # 2. POST to /api/live/devices/refresh
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/live/devices/refresh",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            data2 = json.loads(resp.read().decode("utf-8"))
            assert data2["scope"] == "passive-observed"
            assert isinstance(data2["devices"], list)
    finally:
        server.shutdown()
        server.server_close()

