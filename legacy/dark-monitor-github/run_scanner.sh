#!/bin/bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
source venv/bin/activate
python advanced_scanner.py
python generate_alert_stats.py
python generate_historical_trends.py
python threat_feed_aggregator.py
deactivate

