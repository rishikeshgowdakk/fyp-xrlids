#!/usr/bin/env python3
"""Record all 7 scenes of the XRL-IDARS 1080p demonstration video like a human operator.

Operates the real SOC Operations Console (`http://127.0.0.1:8000` -> `dashboard/demo.html`)
with smooth cursor movements, natural pauses, real Scapy traffic generation, live TreeSHAP
waterfall inspection, active lab firewall isolation + ping reachability probe + rollback,
PCAP file replay, and Live WiFi Sniffing (wlo1) with passive device discovery.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright, Page

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "artifacts" / "open_day_2026"
CLIPS_DIR = OUT_DIR / "clips"
CLIPS_DIR.mkdir(parents=True, exist_ok=True)

DASHBOARD_URL = "http://127.0.0.1:8000"

CURSOR_INIT_JS = """
(() => {
  if (document.getElementById('demo-human-cursor')) return;
  const cursor = document.createElement('div');
  cursor.id = 'demo-human-cursor';
  Object.assign(cursor.style, {
    position: 'fixed',
    top: '540px',
    left: '960px',
    width: '22px',
    height: '22px',
    borderRadius: '50%',
    background: 'radial-gradient(circle, rgba(56,189,248,0.95) 0%, rgba(14,165,233,0.55) 60%, transparent 100%)',
    border: '2.5px solid #ffffff',
    boxShadow: '0 0 18px rgba(56,189,248,0.95)',
    pointerEvents: 'none',
    zIndex: '2147483647',
    transform: 'translate(-50%, -50%)',
    transition: 'top 0.35s cubic-bezier(0.22, 1, 0.36, 1), left 0.35s cubic-bezier(0.22, 1, 0.36, 1), transform 0.14s ease'
  });
  document.body.appendChild(cursor);
})();
"""


def ensure_cursor(page: Page) -> None:
    try:
        page.evaluate(CURSOR_INIT_JS)
    except Exception:
        pass


def move_and_click(page: Page, selector: str, pause_before: float = 0.4, pause_after: float = 0.6) -> bool:
    """Smoothly move the visible human cursor to a target element, highlight it briefly, and click."""
    ensure_cursor(page)
    try:
        loc = page.locator(selector).first
        if loc.count() == 0 or not loc.is_visible():
            return False
        loc.scroll_into_view_if_needed(timeout=2000)
        box = loc.bounding_box()
        if box:
            cx = box["x"] + box["width"] / 2.0
            cy = box["y"] + box["height"] / 2.0
            page.evaluate(
                f"""(() => {{
                  const c = document.getElementById('demo-human-cursor');
                  if (c) {{ c.style.left = '{cx:.1f}px'; c.style.top = '{cy:.1f}px'; }}
                }})()"""
            )
            page.mouse.move(cx, cy, steps=12)
        time.sleep(pause_before)
        page.evaluate(
            """(() => {
              const c = document.getElementById('demo-human-cursor');
              if (c) {
                c.style.transform = 'translate(-50%, -50%) scale(0.72)';
                setTimeout(() => { c.style.transform = 'translate(-50%, -50%) scale(1.0)'; }, 150);
              }
            })()"""
        )
        loc.click(timeout=3000)
        time.sleep(pause_after)
        return True
    except Exception as exc:
        print(f"  [warn] move_and_click({selector}) skipped: {exc}")
        return False


def hover_element(page: Page, selector: str, hold_s: float = 0.8) -> None:
    """Smoothly move the human cursor over an element without clicking."""
    ensure_cursor(page)
    try:
        loc = page.locator(selector).first
        if loc.count() == 0 or not loc.is_visible():
            time.sleep(hold_s)
            return
        box = loc.bounding_box()
        if box:
            cx = box["x"] + min(box["width"] / 2.0, 260.0)
            cy = box["y"] + min(box["height"] / 2.0, 80.0)
            page.evaluate(
                f"""(() => {{
                  const c = document.getElementById('demo-human-cursor');
                  if (c) {{ c.style.left = '{cx:.1f}px'; c.style.top = '{cy:.1f}px'; }}
                }})()"""
            )
            page.mouse.move(cx, cy, steps=12)
        time.sleep(hold_s)
    except Exception:
        time.sleep(hold_s)


def smooth_scroll(page: Page, target_y: int, wait_s: float = 0.9) -> None:
    try:
        page.evaluate(f"window.scrollTo({{ top: {target_y}, behavior: 'smooth' }});")
    except Exception:
        pass
    time.sleep(wait_s)


def collapse_arch_if_open(page: Page) -> None:
    """Collapse the SVG architecture hero panel so the main 2-column SOC workspace fills the 1080p screen."""
    try:
        page.evaluate(
            """(() => {
              const body = document.getElementById('arch-body');
              if (body && !body.classList.contains('collapsed')) {
                if (typeof toggleArch === 'function') toggleArch();
              }
            })()"""
        )
    except Exception:
        pass


def api_post(path: str, payload: dict | None = None) -> dict:
    req = urllib.request.Request(
        f"{DASHBOARD_URL}{path}",
        data=json.dumps(payload or {}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Origin": DASHBOARD_URL},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def record_static_html(browser, html_path: Path, out_webm: Path, duration_s: float) -> None:
    print(f"Recording static HTML card {html_path.name} -> {out_webm.name} ({duration_s:.1f}s)...")
    temp_dir = CLIPS_DIR / f"tmp_{out_webm.stem}"
    if temp_dir.exists():
        shutil.rmtree(temp_dir)
    temp_dir.mkdir(parents=True)

    context = browser.new_context(
        viewport={"width": 1920, "height": 1080},
        record_video_dir=str(temp_dir),
        record_video_size={"width": 1920, "height": 1080},
        device_scale_factor=1,
    )
    page = context.new_page()
    page.goto(f"file://{html_path.resolve()}", wait_until="load")
    time.sleep(duration_s + 0.6)
    video_path = page.video.path()
    context.close()
    shutil.move(str(video_path), str(out_webm))
    shutil.rmtree(temp_dir, ignore_errors=True)


def record_scene(browser, name: str, duration_s: float, action_fn) -> None:
    out_webm = CLIPS_DIR / f"{name}.webm"
    print(f"Recording live console scene {name} -> {out_webm.name} (target {duration_s:.1f}s)...")
    temp_dir = CLIPS_DIR / f"tmp_{name}"
    if temp_dir.exists():
        shutil.rmtree(temp_dir)
    temp_dir.mkdir(parents=True)

    context = browser.new_context(
        viewport={"width": 1920, "height": 1080},
        record_video_dir=str(temp_dir),
        record_video_size={"width": 1920, "height": 1080},
        device_scale_factor=1,
    )
    page = context.new_page()
    t0 = time.time()
    action_fn(page, duration_s)
    elapsed = time.time() - t0
    rem = (duration_s + 0.6) - elapsed
    if rem > 0:
        time.sleep(rem)

    video_path = page.video.path()
    context.close()
    shutil.move(str(video_path), str(out_webm))
    shutil.rmtree(temp_dir, ignore_errors=True)


def scene2_overview_fn(page: Page, duration_s: float) -> None:
    """Scene 2: SOC Operations Console overview, benchmark ground-truth strip, and interactive pipeline architecture."""
    api_post("/api/demo/stop")
    api_post("/api/demo/reset")
    page.goto(DASHBOARD_URL, wait_until="networkidle")
    ensure_cursor(page)
    time.sleep(1.0)

    # Hover across the top benchmark verification strip
    hover_element(page, ".benchmark-strip", hold_s=2.0)

    # Trace across the End-to-End Pipeline Architecture SVG (Perception -> TreeSHAP -> 6D DQN -> Safety Shield)
    hover_element(page, "#arch-body", hold_s=3.2)

    # Collapse architecture drawer smoothly so the live workspace is front and center
    move_and_click(page, ".arch-header", pause_before=0.5, pause_after=1.5)
    hover_element(page, ".control-bar", hold_s=1.2)


def scene3_benign_fn(page: Page, duration_s: float) -> None:
    """Scene 3: Start live monitoring in Isolated Lab, auto-generate Benign traffic, inspect ALLOW, test reachability."""
    api_post("/api/demo/stop")
    api_post("/api/demo/reset")
    page.goto(DASHBOARD_URL, wait_until="networkidle")
    ensure_cursor(page)
    collapse_arch_if_open(page)
    time.sleep(0.5)

    # Ensure Isolated Lab Simulation mode is selected and click Start Monitoring
    hover_element(page, "#select-mode", hold_s=0.4)
    page.select_option("#select-mode", "isolated_lab")
    move_and_click(page, "#btn-start", pause_before=0.35, pause_after=0.9)

    # Select Scenario A: Normal HTTP Browsing Session and launch Scapy traffic generator
    hover_element(page, "#select-scenario", hold_s=0.35)
    page.select_option("#select-scenario", "scenario_a_benign")
    move_and_click(page, "#btn-launch-sim", pause_before=0.35, pause_after=2.0)

    # Click the first benign flow row to show BENIGN + ALLOW in the 4-Point SOC Decision Card
    move_and_click(page, "#tbody-detection tr", pause_before=0.3, pause_after=1.1)

    # Click Test Reachability (Ping Probe) to show 4/4 echo replies received (Connectivity ACTIVE)
    move_and_click(page, "#btn-demo-ping", pause_before=0.35, pause_after=1.5)
    hover_element(page, "#ping-test-status", hold_s=1.0)


def scene4_attack_eval_fn(page: Page, duration_s: float) -> None:
    """Scene 4: Launch Scapy cyberattacks (SYN Flood, Port Scan, ICMP Flood), inspect 4-Point SOC Decision Card & TreeSHAP, verify firewall drop via Ping Probe, then Rollback/Unblock."""
    page.goto(DASHBOARD_URL, wait_until="networkidle")
    ensure_cursor(page)
    collapse_arch_if_open(page)
    time.sleep(0.5)

    # 1. Launch Scenario C: TCP SYN Flood Burst (Port 80)
    hover_element(page, "#select-scenario", hold_s=0.35)
    page.select_option("#select-scenario", "scenario_c_syn_burst")
    move_and_click(page, "#btn-launch-sim", pause_before=0.35, pause_after=2.2)

    # Click the top attack row in Detection Results to populate the 4-Point SOC Incident Decision Card
    move_and_click(page, "#tbody-detection tr", pause_before=0.35, pause_after=1.2)

    # Hover over Point 1 (XGBoost + RFC Rule), Point 2 (TreeSHAP waterfall bars), Point 3 (Dueling DQN ISOLATE), Point 4 (Safety Shield & Firewall)
    hover_element(page, "#soc-rf-score", hold_s=1.2)
    hover_element(page, "#shap-bars-container", hold_s=2.4)
    hover_element(page, "#resp-dqn-action", hold_s=1.4)

    # 2. Also launch Scenario B: Multi-Port Scan Recon
    page.select_option("#select-scenario", "scenario_b_port_scan")
    time.sleep(0.25)
    move_and_click(page, "#btn-launch-sim", pause_before=0.3, pause_after=2.0)

    # 3. Also launch Scenario D: ICMP Ping Flood Burst
    page.select_option("#select-scenario", "scenario_d_icmp_burst")
    time.sleep(0.25)
    move_and_click(page, "#btn-launch-sim", pause_before=0.3, pause_after=1.8)

    # Ensure Attacker IP (10.200.1.2) is actively isolated in the Lab Firewall and test reachability (4/4 dropped!)
    move_and_click(page, "#btn-demo-block", pause_before=0.35, pause_after=0.9)
    move_and_click(page, "#btn-demo-ping", pause_before=0.35, pause_after=1.8)
    hover_element(page, "#ping-test-status", hold_s=1.5)

    # Click Rollback / Unblock to restore normal connectivity and verify with Ping Probe (4/4 delivered!)
    move_and_click(page, "#btn-demo-unblock", pause_before=0.4, pause_after=1.0)
    move_and_click(page, "#btn-demo-ping", pause_before=0.35, pause_after=1.5)


def scene5_audit_devices_fn(page: Page, duration_s: float) -> None:
    """Scene 5: Switch to PCAP File Replay (sample_traffic.pcap), then Live Sniffing (wlo1), and scroll down to Latency, Timeline & Passive WiFi Device Discovery."""
    page.goto(DASHBOARD_URL, wait_until="networkidle")
    ensure_cursor(page)
    collapse_arch_if_open(page)
    time.sleep(0.5)

    # Switch to PCAP File Replay mode (switchMode() automatically restarts the session in PCAP mode!)
    hover_element(page, "#select-mode", hold_s=0.35)
    page.select_option("#select-mode", "pcap")
    time.sleep(2.4)

    # Click a PCAP flow row in the detection queue
    move_and_click(page, "#tbody-detection tr", pause_before=0.3, pause_after=1.0)

    # Switch to Live Sniffing (wlo1) mode
    hover_element(page, "#select-mode", hold_s=0.35)
    page.select_option("#select-mode", "live")
    time.sleep(1.2)

    # Smoothly scroll down to Pipeline Latency Percentiles & Real-Time SOC Audit Timeline
    smooth_scroll(page, 520, wait_s=1.8)
    hover_element(page, "#timeline-list", hold_s=1.4)

    # Smoothly scroll down to Live WiFi Network & Passive Device Discovery (wlo1)
    smooth_scroll(page, 950, wait_s=1.4)
    move_and_click(page, "#btn-refresh-devices", pause_before=0.35, pause_after=1.3)
    hover_element(page, "#table-demo-devices", hold_s=1.5)


def main() -> None:
    manifest_path = OUT_DIR / "scene_manifest.json"
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    s_map = {s["id"]: float(s["duration"]) for s in manifest["scenes"]}

    # Check if dashboard server is already running on 8000; if not, start it as a background process
    server_proc = None
    try:
        urllib.request.urlopen(f"{DASHBOARD_URL}/api/demo/status", timeout=1.5)
        print("Using running XRL-IDARS SOC Operations Console on http://127.0.0.1:8000")
    except Exception:
        print("Starting XRL-IDARS SOC Operations Console on http://127.0.0.1:8000...")
        server_proc = subprocess.Popen(
            [sys.executable, str(REPO_ROOT / "dashboard" / "server.py"), "8000"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            try:
                urllib.request.urlopen(f"{DASHBOARD_URL}/api/demo/status", timeout=1.0)
                break
            except Exception:
                time.sleep(0.5)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path="/usr/bin/google-chrome",
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--window-size=1920,1080"],
            )

            record_static_html(browser, OUT_DIR / "scene1_intro.html", CLIPS_DIR / "scene1_intro.webm", s_map["scene1_intro"])
            record_scene(browser, "scene2_overview", s_map["scene2_overview"], scene2_overview_fn)
            record_scene(browser, "scene3_benign_sim", s_map["scene3_benign_sim"], scene3_benign_fn)
            record_scene(browser, "scene4_attack_eval", s_map["scene4_attack_eval"], scene4_attack_eval_fn)
            record_scene(browser, "scene5_audit_devices", s_map["scene5_audit_devices"], scene5_audit_devices_fn)
            record_static_html(browser, OUT_DIR / "scene6_impact.html", CLIPS_DIR / "scene6_impact.webm", s_map["scene6_impact"])
            record_static_html(browser, OUT_DIR / "scene7_closing.html", CLIPS_DIR / "scene7_closing.webm", s_map["scene7_closing"])

            browser.close()
        print("All 7 scenes recorded successfully!")
    finally:
        if server_proc is not None:
            server_proc.terminate()


if __name__ == "__main__":
    main()
