#!/bin/bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="$DIR/tor_data/tor.pid"

if [ -f "$PID_FILE" ]; then
    PID=$(cat "$PID_FILE")
    if kill -0 "$PID" 2>/dev/null; then
        echo "[*] Stopping Tor process ($PID)..."
        kill "$PID"
        rm -f "$PID_FILE"
        echo "[+] Tor stopped."
        exit 0
    fi
fi

pkill -f "tor --SocksPort 9050" && echo "[+] Tor stopped." || echo "[*] Tor was not running."
