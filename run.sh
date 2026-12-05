#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -x "$DIR/.venv/bin/python" ]; then
    PYTHON="$DIR/.venv/bin/python"
    PYTEST="$DIR/.venv/bin/pytest"
elif [ -n "${VIRTUAL_ENV:-}" ] && [ -x "$VIRTUAL_ENV/bin/python" ]; then
    PYTHON="$VIRTUAL_ENV/bin/python"
    PYTEST="$VIRTUAL_ENV/bin/pytest"
elif command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
    PYTEST="$(command -v pytest 2>/dev/null || true)"
elif command -v python >/dev/null 2>&1; then
    PYTHON="$(command -v python)"
    PYTEST="$(command -v pytest 2>/dev/null || true)"
else
    echo "ERROR: Python executable not found (checked $DIR/.venv/bin/python, VIRTUAL_ENV, python3, python)." >&2
    echo "" >&2
    echo "Please set up the virtual environment before running this script:" >&2
    echo "  python3 -m venv .venv" >&2
    echo "  .venv/bin/pip install -r requirements.txt" >&2
    echo "  .venv/bin/pip install -e ." >&2
    exit 1
fi

ensure_port_available() {
    local target_port="$1"
    "$PYTHON" - "$target_port" <<'PYEOF'
import os
import pwd
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

port = int(sys.argv[1])

def is_port_listening(p: int) -> str | None:
    proc = subprocess.run(
        ["ss", "-H", "-tlnp", f"sport = :{p}"],
        capture_output=True,
        text=True,
        check=False,
    )
    out = proc.stdout.strip()
    return out if out else None

ss_line = is_port_listening(port)
if not ss_line:
    sys.exit(0)  # Port is free; touch nothing.

# 1. Extract exact socket-owning PID from ss output if visible to current user/root
pid: int | None = None
m = re.search(r"pid=(\d+)", ss_line)
if m:
    pid = int(m.group(1))

def inspect_pid(cand_pid: int) -> tuple[bool, int | None, str, str]:
    """Return (is_xrlids_server, server_port, owner_user, cmd_str)."""
    try:
        st = os.stat(f"/proc/{cand_pid}")
        owner = pwd.getpwuid(st.st_uid).pw_name
        raw = Path(f"/proc/{cand_pid}/cmdline").read_bytes()
        parts = [x.decode("utf-8", errors="replace") for x in raw.split(b"\x00") if x]
    except OSError:
        return False, None, "", ""
    cmd_str = " ".join(parts)
    srv_idx = next((i for i, tok in enumerate(parts) if tok.endswith("dashboard/server.py")), -1)
    if srv_idx < 0:
        return False, None, owner, cmd_str
    # Parse positional port argument after dashboard/server.py (default 8000)
    srv_port = 8000
    i = srv_idx + 1
    while i < len(parts):
        tok = parts[i]
        if tok.isdigit():
            srv_port = int(tok)
            break
        if tok in ("--host", "--benchmark", "--iface", "--bpf"):
            i += 2
            continue
        i += 1
    return True, srv_port, owner, cmd_str

if pid is not None:
    is_xrl, srv_port, owner, cmd_str = inspect_pid(pid)
    if not is_xrl:
        print(
            f"ERROR: Port {port} is occupied by non-XRL-IDARS process PID {pid} ({owner}: {cmd_str}).\n"
            f"Refusing to terminate unrelated process. Choose another port (e.g. ./run.sh dashboard {port + 1}).",
            file=sys.stderr,
        )
        sys.exit(1)
else:
    # Non-root user cannot read root socket PIDs from `ss -p`; scan /proc for XRL-IDARS bound to `port`
    matched: tuple[int, str, str] | None = None
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        cpid = int(entry.name)
        is_xrl, srv_port, owner, cmd_str = inspect_pid(cpid)
        if is_xrl and srv_port == port:
            matched = (cpid, owner, cmd_str)
            break
    if matched is None:
        print(
            f"ERROR: Port {port} is occupied by another privileged process not matching XRL-IDARS on port {port}.\n"
            f"Choose a free port (e.g. ./run.sh dashboard {port + 1}) or inspect with 'sudo ss -tlnp sport = :{port}'.",
            file=sys.stderr,
        )
        sys.exit(1)
    pid, owner, cmd_str = matched

cur_uid = os.geteuid()
cur_user = pwd.getpwuid(cur_uid).pw_name
if cur_uid != 0 and owner != cur_user:
    print(
        f"ERROR: Port {port} is currently bound by a '{owner}'-owned XRL-IDARS server (PID {pid}).\n"
        f"  • To replace it in live mode : sudo ./run.sh live {port}\n"
        f"  • To stop it explicitly      : sudo kill {pid}\n"
        f"  • Or use an alternate port   : ./run.sh dashboard {port + 1}",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"Stopping existing XRL-IDARS server on port {port} (PID {pid}, owner {owner})...")
try:
    os.kill(pid, signal.SIGTERM)
except OSError as exc:
    print(f"ERROR: Failed to stop PID {pid} on port {port}: {exc}", file=sys.stderr)
    sys.exit(1)

deadline = time.monotonic() + 3.0
while time.monotonic() < deadline:
    if not is_port_listening(port):
        sys.exit(0)
    time.sleep(0.1)

print(f"ERROR: Port {port} is still occupied after SIGTERM to PID {pid}.", file=sys.stderr)
sys.exit(1)
PYEOF
}

case "${1:-dashboard}" in
    dashboard|dash|web)
        PORT="${2:-8000}"
        BENCH="${3:-unified}"
        ensure_port_available "$PORT"
        echo "Starting XRL-IDARS Dashboard (Unified Cross-Dataset Model) at http://127.0.0.1:${PORT} ..."
        "$PYTHON" "$DIR/dashboard/server.py" "$PORT" --benchmark "$BENCH"
        ;;
    live)
        PORT="${2:-8000}"
        BENCH="${3:-unified}"
        IFACE="${4:-}"
        ensure_port_available "$PORT"
        if [ -n "$IFACE" ]; then
            echo "Starting XRL-IDARS LIVE Capture Dashboard (interface=${IFACE}) at http://127.0.0.1:${PORT} ..."
            "$PYTHON" "$DIR/dashboard/server.py" "$PORT" --live --benchmark "$BENCH" --iface "$IFACE"
        else
            echo "Starting XRL-IDARS LIVE Capture Dashboard (wlo1 + lo) at http://127.0.0.1:${PORT} ..."
            "$PYTHON" "$DIR/dashboard/server.py" "$PORT" --live --benchmark "$BENCH"
        fi
        ;;
    live-test|attack-demo)
        shift || true
        "$PYTHON" "$DIR/scripts/demo/live_wire_demo_tool.py" "$@"
        ;;
    verify|check)
        echo "Running fresh-clone exhibition verification..."
        "$PYTHON" "$DIR/scripts/verify_fresh_clone_exhibition.py"
        ;;
    demo|replay)
        echo "Running PCAP replay demo..."
        "$PYTHON" "$DIR/scripts/demo/run_replay_demo.py"
        ;;
    test)
        echo "Running test suite..."
        if [ -n "${PYTEST:-}" ] && [ -x "$PYTEST" ]; then
            "$PYTEST" -q
        else
            "$PYTHON" -m pytest -q
        fi
        ;;
    help|-h|--help)
        echo "Usage: ./run.sh [dashboard|live|live-test|verify|demo|test] [port] [benchmark] [iface]"
        exit 0
        ;;
    *)
        echo "Usage: ./run.sh [dashboard|live|live-test|verify|demo|test] [port] [benchmark] [iface]"
        exit 1
        ;;
esac
