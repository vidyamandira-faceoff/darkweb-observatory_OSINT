#!/bin/bash
# ==============================================================================
# Dark Web Observatory — Stop All Services
# ==============================================================================
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "[*] Stopping Dark Web Observatory backend servers..."
if [ -f "logs/server.pid" ]; then
    PID=$(cat logs/server.pid 2>/dev/null)
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
        kill "$PID" 2>/dev/null || true
        echo "[+] Stopped server PID $PID"
    fi
    rm -f logs/server.pid
fi

fuser -k 8080/tcp 2>/dev/null || true
fuser -k 5000/tcp 2>/dev/null || true
pkill -9 -f "server.py" 2>/dev/null || true
pkill -9 -f "http.server" 2>/dev/null || true

if [ -f "./stop_tor.sh" ]; then
    bash "./stop_tor.sh"
fi

echo "[+] All Dark Web Observatory services stopped."
