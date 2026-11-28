#!/bin/bash
# ==============================================================================
# Dark Web Observatory — Complete Unified Platform Launcher (Permanent Daemon)
# ==============================================================================
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

echo "============================================================"
echo "  DARK WEB OBSERVATORY — FULL-STACK LAUNCHER"
echo "============================================================"

# 1. Free ports 8080 & 5000 from any conflicting static servers
fuser -k 8080/tcp 2>/dev/null || true
fuser -k 5000/tcp 2>/dev/null || true
pkill -9 -f "http.server" 2>/dev/null || true
pkill -9 -f "server.py" 2>/dev/null || true
sleep 1

# 2. Start Tor SOCKS5 Proxy if not running
if [ -f "./start_tor.sh" ]; then
    bash "./start_tor.sh"
fi

# 3. Activate Virtual Environment
if [ -d "venv" ]; then
    source venv/bin/activate
fi

# 4. Launch backend server as a true detached daemon on both ports 8080 & 5000
echo "[*] Starting backend daemon on ports 8080 and 5000..."
python server.py --port 8080 --alt-port 5000 --daemon

sleep 1
if fuser 8080/tcp >/dev/null 2>&1; then
    echo "[+] Full-stack server is ONLINE and permanent (PID: $(cat logs/server.pid 2>/dev/null))!"
    echo "[+] Access Live Dashboard: http://127.0.0.1:8080 (or http://0.0.0.0:8080)"
    echo "============================================================"
else
    echo "[*] Launching server..."
    exec python server.py --port 8080 --alt-port 5000
fi
