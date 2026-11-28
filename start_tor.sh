#!/bin/bash
# ==============================================================================
# Start User-Space Tor SOCKS Proxy (No Root Required)
# ==============================================================================
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOR_BIN="$DIR/bin_tor/usr/bin/tor"
if [ ! -f "$TOR_BIN" ]; then
    TOR_BIN="$(which tor 2>/dev/null)"
fi

if [ -z "$TOR_BIN" ] || [ ! -x "$TOR_BIN" ]; then
    echo "[!] Tor binary not found. Please run: sudo dnf install -y tor"
    exit 1
fi

DATA_DIR="$DIR/tor_data"
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

# Check if port 9050 is already listening
if ss -tulpn 2>/dev/null | grep -q 9050; then
    echo "[+] Tor SOCKS proxy is already listening on 127.0.0.1:9050."
    exit 0
fi

echo "[*] Launching Tor SOCKS5 proxy on 127.0.0.1:9050..."
"$TOR_BIN" --SocksPort 9050 --DataDirectory "$DATA_DIR" --PidFile "$DATA_DIR/tor.pid" --Log "notice file $DATA_DIR/tor.log" --RunAsDaemon 1

# Wait for Tor to initialize
for i in {1..10}; do
    if ss -tulpn 2>/dev/null | grep -q 9050; then
        echo "[+] Tor SOCKS5 proxy is ONLINE and listening on 127.0.0.1:9050!"
        exit 0
    fi
    sleep 1
done

echo "[*] Tor process launched. Initializing circuits (check $DATA_DIR/tor.log)..."
