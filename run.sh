#!/usr/bin/env bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="$DIR/.venv/bin/python"
PYTEST="$DIR/.venv/bin/pytest"

if [ ! -x "$PYTHON" ]; then
    echo "ERROR: Virtual environment not found or python executable is missing at:"
    echo "  $DIR/.venv"
    echo ""
    echo "Please set up the virtual environment before running this script:"
    echo "  python3 -m venv .venv"
    echo "  .venv/bin/pip install -r requirements.txt"
    echo "  .venv/bin/pip install -e ."
    exit 1
fi

case "${1:-dashboard}" in
    dashboard|dash|web)
        echo "Starting XRL-IDARS Dashboard (Unified Cross-Dataset Model) at http://127.0.0.1:${2:-8000} ..."
        "$PYTHON" "$DIR/dashboard/server.py" "${2:-8000}" --benchmark "${3:-unified}"
        ;;
    live)
        echo "Starting XRL-IDARS LIVE Capture Dashboard at http://127.0.0.1:${2:-8000} ..."
        "$PYTHON" "$DIR/dashboard/server.py" "${2:-8000}" --live --benchmark "${3:-unified}"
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
        "$PYTEST" -q
        ;;
    help|-h|--help)
        echo "Usage: ./run.sh [dashboard|live|verify|demo|test] [port] [benchmark]"
        exit 0
        ;;
    *)
        echo "Usage: ./run.sh [dashboard|live|verify|demo|test] [port] [benchmark]"
        exit 1
        ;;
esac
