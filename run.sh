#!/usr/bin/env bash
# Quick-start wrapper.
#
# Usage:
#   ./run.sh live              # start live capture (needs sudo on macOS/Linux)
#   ./run.sh live --enable-block   # also auto-block attackers via iptables (Linux)
#   ./run.sh demo              # analyze the synthetic pcap (no root needed)
#   ./run.sh test              # run unit + integration tests
#   ./run.sh pcap <file>       # analyze a pcap file
#
# First time setup:
#   python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

set -euo pipefail
cd "$(dirname "$0")"

VENV=".venv"
if [ ! -d "$VENV" ]; then
    echo "[setup] creating venv..."
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install -q -r requirements.txt
fi

PY="$VENV/bin/python"

case "${1:-demo}" in
    live)
        shift
        # raw sockets need root; sudo if not already root
        if [ "$(id -u)" -ne 0 ]; then
            echo "[run] need root for packet capture, re-running with sudo..."
            exec sudo "$0" live "$@"
        fi
        exec "$PY" -m psd.cli live "$@"
        ;;
    demo)
        if [ ! -f tests/fixtures/synthetic_scan.pcap ]; then
            "$PY" generate_test_pcap.py
        fi
        exec "$PY" -m psd.cli pcap tests/fixtures/synthetic_scan.pcap
        ;;
    test)
        shift
        exec "$PY" -m unittest tests.test_detector -v "$@"
        ;;
    pcap)
        shift
        exec "$PY" -m psd.cli pcap "$@"
        ;;
    status)
        exec "$PY" -m psd.cli status
        ;;
    *)
        echo "usage: $0 {live|demo|test|pcap|status} [args...]" >&2
        exit 2
        ;;
esac
