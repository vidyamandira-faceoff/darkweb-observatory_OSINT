#!/usr/bin/env python3
"""
Dark Web Observatory - Unified Full-Stack Backend Server
Provides full REST APIs, Tor proxy status checking, on-demand scanning,
live target management, threat feed aggregation, IP reputation lookups,
and serves the modern Threat Intelligence Dashboard.
"""

import os
import sys
import ast
import concurrent.futures
import json
import time
import socket
import datetime
import threading
import traceback
import requests
from flask import Flask, request, jsonify, send_from_directory, render_template_string
from flask_cors import CORS

# Project Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SCANNER_FILE = os.path.join(BASE_DIR, "advanced_scanner.py")
BACKUP_DIR = os.path.join(BASE_DIR, "backups")
WEB_DIR = os.environ.get("WEB_ROOT") or (
    "/var/www/html" if os.path.exists("/var/www/html") and os.access("/var/www/html", os.W_OK)
    else os.path.join(BASE_DIR, "web")
)
os.makedirs(BACKUP_DIR, exist_ok=True)
os.makedirs(WEB_DIR, exist_ok=True)

# Add base directory to sys.path
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

app = Flask(__name__, static_folder=WEB_DIR)
app.secret_key = os.urandom(24)
CORS(app)

# Global background scanner state
SCAN_LOCK = threading.Lock()
SCAN_STATE = {
    "is_running": False,
    "started_at": None,
    "last_finished": None,
    "status_message": "Idle",
    "last_error": None
}

def is_tor_online(host="127.0.0.1", port=9050, timeout=0.8):
    """Check if Tor SOCKS proxy is listening on host:port"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        result = s.connect_ex((host, port))
        s.close()
        return result == 0
    except Exception:
        return False

def load_json_file(filepath, default=None):
    """Safely load a JSON file"""
    if default is None:
        default = {}
    if not os.path.exists(filepath):
        return default
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def save_json_file(filepath, data):
    """Safely write JSON file"""
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return True
    except Exception as e:
        print(f"[!] Error saving {filepath}: {e}", file=sys.stderr)
        return False

def get_targets_from_code():
    """Extract TARGETS list from advanced_scanner.py securely using AST"""
    try:
        with open(SCANNER_FILE, "r", encoding="utf-8") as f:
            content = f.read()
        start = content.find("TARGETS = [")
        if start == -1:
            return [], content
        end = content.find("]\n", start)
        if end == -1:
            end = content.find("]", start) + 1
        else:
            end += 1
        targets_str = content[start:end]
        clean_expr = targets_str.replace("TARGETS = ", "").strip()
        targets = ast.literal_eval(clean_expr)
        return targets, content
    except Exception as e:
        print(f"[!] Error reading targets: {e}", file=sys.stderr)
        return [], ""

def save_targets_to_code(targets, original_content):
    """Write updated TARGETS back to advanced_scanner.py with backup and escaped literals"""
    try:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(BACKUP_DIR, f"advanced_scanner_{timestamp}.py")
        with open(backup_path, "w", encoding="utf-8") as f:
            f.write(original_content)

        targets_str = "TARGETS = [\n"
        for t in targets:
            name_val = json.dumps(str(t.get("name", "")))
            url_val = json.dumps(str(t.get("url", "")))
            cat_val = json.dumps(str(t.get("category", "other")))
            risk_val = json.dumps(str(t.get("risk", "low")))
            deep_val = "True" if t.get("deep_scan") else "False"

            targets_str += "    {\n"
            targets_str += f'        "name": {name_val},\n'
            targets_str += f'        "url": {url_val},\n'
            targets_str += f'        "category": {cat_val},\n'
            targets_str += f'        "deep_scan": {deep_val},\n'
            targets_str += f'        "risk": {risk_val}\n'
            targets_str += "    },\n"
        targets_str += "]\n"

        start = original_content.find("TARGETS = [")
        end = original_content.find("]\n", start)
        if end == -1:
            end = original_content.find("]", start) + 1
        else:
            end += 2

        new_content = original_content[:start] + targets_str + original_content[end:]
        with open(SCANNER_FILE, "w", encoding="utf-8") as f:
            f.write(new_content)
        return True
    except Exception as e:
        print(f"[!] Error writing targets: {e}", file=sys.stderr)
        return False

def get_merged_targets():
    """Return local TARGETS merged with cached real-world remote targets."""
    local_targets, _ = get_targets_from_code()
    try:
        from remote_targets import load_cached_targets, merge_with_local
        remote = load_cached_targets()
        return merge_with_local(local_targets, remote)
    except Exception:
        return [dict(t, origin="local") for t in local_targets]


# ==============================================================================
# REST API Endpoints
# ==============================================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """Return overall observatory health, Tor status, and stats"""
    tor_up = is_tor_online()
    targets = get_merged_targets()
    intel_data = load_json_file(os.path.join(WEB_DIR, "intelligence.json"))
    deep_data = load_json_file(os.path.join(WEB_DIR, "deep_scan_results.json"))

    last_scan = intel_data.get("scan_timestamp") or intel_data.get("last_updated") or "Never"
    metrics = intel_data.get("metrics", {})

    total_iocs = 0
    total_emails = 0
    total_btc = 0
    for d in deep_data.values():
        emails = d.get("emails", [])
        btc = d.get("bitcoin", []) or d.get("bitcoin_addresses", [])
        extra = (
            len(d.get("ethereum", []))
            + len(d.get("monero", []))
            + len(d.get("litecoin", []))
            + len(d.get("onions", []))
            + len(d.get("cves", []))
        )
        total_emails += len(emails)
        total_btc += len(btc)
        total_iocs += len(emails) + len(btc) + extra

    return jsonify({
        "status": "online",
        "tor_socks_online": tor_up,
        "tor_proxy": "127.0.0.1:9050",
        "target_count": len(targets),
        "last_scan": last_scan,
        "scanner_state": SCAN_STATE,
        "summary": {
            "total_targets": len(targets),
            "up": metrics.get("up", 0),
            "down": metrics.get("down", len(targets)),
            "deep_scanned": len(deep_data),
            "total_iocs": total_iocs,
            "total_emails": total_emails,
            "total_btc": total_btc
        }
    })

@app.route("/api/start-tor", methods=["POST"])
def api_start_tor():
    """Attempt to start local Tor SOCKS proxy via start_tor.sh"""
    if is_tor_online():
        return jsonify({"success": True, "message": "Tor is already running on 127.0.0.1:9050"})

    try:
        import subprocess
        script = os.path.join(BASE_DIR, "start_tor.sh")
        if os.path.exists(script):
            subprocess.Popen(["bash", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(5):
                time.sleep(1)
                if is_tor_online():
                    return jsonify({"success": True, "message": "Tor SOCKS5 proxy started successfully!"})
            return jsonify({"success": True, "message": "Tor process launched, initializing circuits..."})
        return jsonify({"success": False, "error": "start_tor.sh not found"}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/targets", methods=["GET"])
def api_get_targets():
    """Return merged local + real-world CTI targets enriched with scan history, uptime, and IOC details"""
    targets = get_merged_targets()
    intel_data = load_json_file(os.path.join(WEB_DIR, "intelligence.json"))
    uptime_hist = load_json_file(os.path.join(WEB_DIR, "uptime_history.json"))
    change_hist = load_json_file(os.path.join(WEB_DIR, "change_history.json"))
    deep_db = load_json_file(os.path.join(WEB_DIR, "deep_scan_results.json"))

    results_by_name = {}
    results_by_url = {}
    if "targets" in intel_data:
        for item in intel_data["targets"]:
            results_by_name[item.get("name")] = item
            if item.get("url"):
                results_by_url[item["url"].rstrip("/").lower()] = item

    enriched = []
    for idx, t in enumerate(targets):
        name = t.get("name", "Unknown")
        url_norm = t.get("url", "").rstrip("/").lower()
        cached = results_by_name.get(name) or results_by_url.get(url_norm) or {}
        u_info = uptime_hist.get(name, {})
        c_info = change_hist.get(name, {})
        deep_info = deep_db.get(name)

        checks = u_info.get("checks", [])[-12:]
        spark_dots = ["UP" if c.get("up") else "DOWN" for c in checks]

        uptime_val = u_info.get("uptime_24h")
        if uptime_val is None:
            uptime_val = cached.get("uptime_24h", 0.0)

        status = cached.get("result", {}).get("status")
        if not status:
            if checks:
                status = "UP" if checks[-1].get("up") else "DOWN"
            else:
                status = "UNKNOWN"

        latency = cached.get("result", {}).get("latency", "-")
        page_title = cached.get("result", {}).get("title", "")
        last_changed = c_info.get("last_changed", cached.get("last_changed", "-"))
        if last_changed and len(last_changed) > 16:
            last_changed = last_changed[:16].replace("T", " ")

        emails_count = len(deep_info.get("emails", [])) if deep_info else 0
        btc_count = len(deep_info.get("bitcoin", [])) if deep_info else 0
        extra_count = 0
        if deep_info:
            extra_count = (
                len(deep_info.get("onions", []))
                + len(deep_info.get("ethereum", []))
                + len(deep_info.get("monero", []))
                + len(deep_info.get("cves", []))
            )

        enriched.append({
            "id": idx,
            "name": name,
            "url": t.get("url", ""),
            "category": t.get("category", "other"),
            "risk": t.get("risk", "low"),
            "deep_scan": bool(t.get("deep_scan", False)),
            "origin": t.get("origin", "local"),
            "source": t.get("source", "Local Watchlist"),
            "known_status": t.get("known_status", ""),
            "status": status,
            "latency": latency,
            "title": page_title,
            "uptime_24h": uptime_val,
            "sparkline": spark_dots,
            "last_changed": last_changed,
            "has_deep_data": deep_info is not None,
            "deep_details": deep_info,
            "iocs_count": emails_count + btc_count + extra_count,
            "emails_count": emails_count,
            "btc_count": btc_count
        })

    categories = sorted(list(set(t.get("category", "other") for t in targets)))
    return jsonify({
        "success": True,
        "total": len(enriched),
        "targets": enriched,
        "categories": categories
    })

@app.route("/api/sync-targets", methods=["POST", "OPTIONS"])
def api_sync_targets():
    """Fetch fresh real-world targets from remote CTI repositories"""
    if request.method == "OPTIONS":
        return "", 204
    try:
        from remote_targets import fetch_and_merge
        remote = fetch_and_merge(force=True)
        merged = get_merged_targets()
        return jsonify({
            "success": True,
            "message": f"Synced {len(remote)} real-world CTI targets ({len(merged)} total monitored)",
            "remote_count": len(remote),
            "total": len(merged)
        })
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/targets", methods=["POST"])
def api_add_target():
    """Add a new target to monitoring list"""
    data = request.get_json() or {}
    name = data.get("name", "").strip()
    url = data.get("url", "").strip()
    category = data.get("category", "other").strip()
    risk = data.get("risk", "low").strip()
    deep_scan = bool(data.get("deep_scan", False))

    if not name or not url:
        return jsonify({"success": False, "error": "Name and URL are required"}), 400

    if not (url.startswith("http://") or url.startswith("https://")):
        return jsonify({"success": False, "error": "URL must start with http:// or https://"}), 400

    targets, original_content = get_targets_from_code()
    if any(t.get("url") == url for t in targets):
        return jsonify({"success": False, "error": "Target with this URL already exists"}), 409

    new_target = {
        "name": name,
        "url": url,
        "category": category,
        "risk": risk,
        "deep_scan": deep_scan
    }
    targets.append(new_target)
    if save_targets_to_code(targets, original_content):
        return jsonify({"success": True, "message": f"Added target '{name}'", "target": new_target})
    return jsonify({"success": False, "error": "Failed to save target to code"}), 500

@app.route("/api/targets/<int:idx>", methods=["DELETE"])
def api_delete_target(idx):
    """Delete a local or cached remote target by merged index"""
    url_param = (request.args.get("url") or "").strip().rstrip("/").lower()
    local_targets, original_content = get_targets_from_code()

    # Check if index points inside local targets directly (and matches url if provided)
    if 0 <= idx < len(local_targets) and (not url_param or local_targets[idx].get("url", "").rstrip("/").lower() == url_param):
        deleted = local_targets.pop(idx)
        if save_targets_to_code(local_targets, original_content):
            return jsonify({"success": True, "message": f"Deleted '{deleted.get('name')}'"})
        return jsonify({"success": False, "error": "Failed to update target list"}), 500

    # Otherwise remove from remote cache if present
    try:
        from remote_targets import CACHE_FILE, load_cached_targets
        merged = get_merged_targets()
        target_url = url_param
        target_name = "Target"
        if not target_url and 0 <= idx < len(merged):
            target_url = merged[idx].get("url", "").rstrip("/").lower()
            target_name = merged[idx].get("name", "Target")
        remote = load_cached_targets()
        new_remote = [r for r in remote if r.get("url", "").rstrip("/").lower() != target_url]
        if len(new_remote) < len(remote):
            save_json_file(CACHE_FILE, new_remote)
            return jsonify({"success": True, "message": f"Removed remote target '{target_name}'"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

    return jsonify({"success": False, "error": "Target not found"}), 404

@app.route("/api/scan", methods=["POST", "OPTIONS"])
def api_on_demand_scan():
    """Perform on-demand deep scan against any onion URL"""
    if request.method == "OPTIONS":
        return "", 204

    data = request.get_json() or {}
    url = data.get("url", "").strip()
    if not url:
        return jsonify({"success": False, "error": "No URL provided"}), 400

    tor_up = is_tor_online()
    if not tor_up and ".onion" in url:
        return jsonify({
            "success": False,
            "error": "Tor SOCKS proxy (127.0.0.1:9050) is offline. Start Tor on your system to scan .onion sites.",
            "tor_offline": True,
            "url": url
        }), 503

    try:
        from on_demand_scan import perform_deep_scan
        max_pages = int(data.get("max_crawl_pages", 5))
        max_pages = max(0, min(max_pages, 15))
        result = perform_deep_scan(url, max_crawl_pages=max_pages)
        return jsonify(result)
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": f"Scanner error: {str(e)}", "url": url}), 500

@app.route("/api/run-scanner", methods=["POST"])
def api_trigger_scanner():
    """Trigger full batch scan in background thread"""
    global SCAN_STATE
    req_data = request.get_json(silent=True) or {}
    include_remote = bool(req_data.get("include_remote", True))

    with SCAN_LOCK:
        if SCAN_STATE["is_running"]:
            return jsonify({
                "success": False,
                "message": "Scan already in progress",
                "state": SCAN_STATE
            }), 409

        SCAN_STATE["is_running"] = True
        SCAN_STATE["started_at"] = datetime.datetime.now().isoformat()
        SCAN_STATE["status_message"] = "Scanning targets..."
        SCAN_STATE["last_error"] = None

    def worker():
        global SCAN_STATE
        try:
            import importlib
            import advanced_scanner
            importlib.reload(advanced_scanner)
            advanced_scanner.generate_report(include_remote=include_remote)
            with SCAN_LOCK:
                SCAN_STATE["is_running"] = False
                SCAN_STATE["last_finished"] = datetime.datetime.now().isoformat()
                SCAN_STATE["status_message"] = "Scan completed successfully"
        except Exception as e:
            traceback.print_exc()
            with SCAN_LOCK:
                SCAN_STATE["is_running"] = False
                SCAN_STATE["last_finished"] = datetime.datetime.now().isoformat()
                SCAN_STATE["status_message"] = "Scan failed"
                SCAN_STATE["last_error"] = str(e)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    return jsonify({
        "success": True,
        "message": "Full scan initiated in background",
        "state": SCAN_STATE
    })

@app.route("/api/scan-status", methods=["GET"])
def api_scan_status():
    """Check status of active background scan"""
    return jsonify(SCAN_STATE)

@app.route("/api/news", methods=["GET"])
def api_get_news():
    """Get categorized threat intelligence news articles"""
    news_file = os.path.join(WEB_DIR, "news_feed.json")
    data = load_json_file(news_file, {"articles": [], "total_articles": 0})
    return jsonify(data)

@app.route("/api/refresh-news", methods=["POST", "OPTIONS"])
def api_refresh_news():
    """Fetch latest cybersecurity news from RSS feeds"""
    if request.method == "OPTIONS":
        return "", 204

    try:
        from news_feed_aggregator import aggregate_news_feed
        aggregate_news_feed()
        news_file = os.path.join(WEB_DIR, "news_feed.json")
        data = load_json_file(news_file, {"articles": []})
        return jsonify({
            "success": True,
            "message": f"Updated {len(data.get('articles', []))} news articles",
            "articles": data.get("articles", [])
        })
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/threat-feeds", methods=["GET"])
def api_get_threat_feeds():
    """Get abuse.ch threat feeds (URLhaus, Feodo, ThreatFox, SSLBL)"""
    feed_file = os.path.join(WEB_DIR, "threat_feeds.json")
    data = load_json_file(feed_file, {})
    return jsonify({
        "success": True,
        "feeds": data.get("feeds", {}),
        "total_threats": data.get("total_threats", 0),
        "last_updated": data.get("last_updated", "Never")
    })

@app.route("/api/refresh-threat-feeds", methods=["POST"])
def api_refresh_threat_feeds():
    """Trigger background update of external threat feeds"""
    try:
        from threat_feed_aggregator import aggregate_all_feeds
        data = aggregate_all_feeds()
        return jsonify({
            "success": True,
            "message": "Threat feeds refreshed",
            "total_threats": data.get("total_threats", 0)
        })
    except Exception as e:
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500

@app.route("/api/check-ip", methods=["POST", "OPTIONS"])
def api_check_ip():
    """Investigate IP reputation against full threat blocklists, geo-intel, Shodan InternetDB, Tor Onionoo & RDAP"""
    if request.method == "OPTIONS":
        return "", 204

    data = request.get_json() or {}
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"success": False, "error": "No IP address provided"}), 400

    parts = ip.split(".")
    is_valid_ipv4 = len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
    if not is_valid_ipv4 and ":" not in ip:
        return jsonify({"success": False, "error": "Invalid IP address format"}), 400

    # 1. Check ALL local threat feeds (thousands of real indicators)
    feed_file = os.path.join(WEB_DIR, "threat_feeds.json")
    feeds_data = load_json_file(feed_file, {})
    feeds = feeds_data.get("feeds", {})

    feodo_raw = feeds.get("feodotracker", [])
    feodo_ips = feodo_raw.get("items", []) if isinstance(feodo_raw, dict) else (feodo_raw if isinstance(feodo_raw, list) else [])

    threatfox_raw = feeds.get("threatfox", [])
    threatfox_items = threatfox_raw.get("items", []) if isinstance(threatfox_raw, dict) else (threatfox_raw if isinstance(threatfox_raw, list) else [])

    urlhaus_raw = feeds.get("urlhaus", [])
    urlhaus_items = urlhaus_raw.get("items", []) if isinstance(urlhaus_raw, dict) else (urlhaus_raw if isinstance(urlhaus_raw, list) else [])

    is_botnet_c2 = False
    matching_threats = []
    for item in feodo_ips:
        if item.get("ip") == ip or item.get("ip_address") == ip:
            is_botnet_c2 = True
            matching_threats.append({
                "source": item.get("source", "Feodo Tracker (Abuse.ch)"),
                "category": "Botnet C2",
                "details": item.get("malware", "Unknown Botnet C2")
            })

    for item in threatfox_items:
        if ip == str(item.get("ioc", "")).split(":")[0]:
            matching_threats.append({
                "source": item.get("source", "CTI Threat Blocklist"),
                "category": item.get("threat_type", "Malicious IOC"),
                "details": item.get("malware_printable") or item.get("malware", "Compromised Host")
            })

    for item in urlhaus_items:
        if ip in str(item.get("url", "")):
            matching_threats.append({
                "source": item.get("source", "Malware URL Feed"),
                "category": item.get("threat_type", "Malware Hosting IP"),
                "details": str(item.get("url", ""))[:100]
            })

    # 2. Query 4 external live OSINT endpoints concurrently (all free, no API key required)
    def _fetch_geo():
        try:
            fields = "status,message,continent,country,countryCode,regionName,city,zip,lat,lon,timezone,currency,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
            r = requests.get(f"http://ip-api.com/json/{ip}?fields={fields}", timeout=5)
            if r.status_code == 200:
                res = r.json()
                if res.get("status") == "success":
                    return res
        except Exception:
            pass
        return {}

    def _fetch_internetdb():
        try:
            r = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=5)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return {}

    def _fetch_onionoo():
        try:
            r = requests.get(f"https://onionoo.torproject.org/details?search={ip}", timeout=6)
            if r.status_code == 200:
                relays = r.json().get("relays", [])
                return [
                    {
                        "nickname": rl.get("nickname", "Unnamed"),
                        "running": rl.get("running", False),
                        "flags": rl.get("flags", []),
                        "version": rl.get("version", ""),
                        "platform": rl.get("platform", ""),
                        "observed_bandwidth": rl.get("observed_bandwidth", 0),
                        "contact": rl.get("contact", ""),
                        "fingerprint": rl.get("fingerprint", ""),
                    }
                    for rl in relays[:5]
                ]
        except Exception:
            pass
        return []

    def _fetch_rdap():
        try:
            r = requests.get(f"https://rdap.org/ip/{ip}", timeout=5, headers={"Accept": "application/rdap+json, application/json"})
            if r.status_code == 200:
                d = r.json()
                cidr_list = []
                for c in d.get("cidr0_cidrs", []):
                    pfx = c.get("v4prefix") or c.get("v6prefix")
                    ln = c.get("length")
                    if pfx and ln is not None:
                        cidr_list.append(f"{pfx}/{ln}")
                return {
                    "name": d.get("name", ""),
                    "handle": d.get("handle", ""),
                    "type": d.get("type", ""),
                    "startAddress": d.get("startAddress", ""),
                    "endAddress": d.get("endAddress", ""),
                    "cidrs": cidr_list,
                    "country": d.get("country", ""),
                }
        except Exception:
            pass
        return {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_geo = ex.submit(_fetch_geo)
        f_idb = ex.submit(_fetch_internetdb)
        f_tor = ex.submit(_fetch_onionoo)
        f_rdap = ex.submit(_fetch_rdap)
        geo_data = f_geo.result()
        internetdb = f_idb.result()
        tor_relays = f_tor.result()
        rdap_info = f_rdap.result()

    is_tor_node = len(tor_relays) > 0
    is_tor_exit = any("Exit" in rl.get("flags", []) for rl in tor_relays)
    shodan_vulns = internetdb.get("vulns", [])
    shodan_ports = internetdb.get("ports", [])
    shodan_tags = internetdb.get("tags", [])

    # 3. Calculate comprehensive Risk Score
    score = 5
    if is_botnet_c2:
        score = 98
    elif matching_threats:
        score = 88
    else:
        if is_tor_exit or "tor" in shodan_tags:
            score += 45
        elif is_tor_node or geo_data.get("proxy"):
            score += 35
        if geo_data.get("hosting"):
            score += 15
        if shodan_vulns:
            score += min(30, len(shodan_vulns) * 5)
        score = min(score, 95)

    usage_flags = []
    if is_tor_exit:
        usage_flags.append("Tor Exit Node")
    elif is_tor_node:
        usage_flags.append("Tor Relay")
    if geo_data.get("proxy"):
        usage_flags.append("Proxy / VPN")
    if geo_data.get("hosting"):
        usage_flags.append("Data Center / Hosting")
    if geo_data.get("mobile"):
        usage_flags.append("Mobile Carrier")
    usage_str = " · ".join(usage_flags) if usage_flags else "Broadband / Enterprise Network"

    return jsonify({
        "success": True,
        "data": {
            "ip": ip,
            "abuseConfidenceScore": score,
            "is_confirmed_malicious": len(matching_threats) > 0,
            "threat_matches": matching_threats,
            "isp": geo_data.get("isp", "Unknown ISP"),
            "org": geo_data.get("org", "Unknown Org"),
            "asn": geo_data.get("as", "Unknown ASN"),
            "asname": geo_data.get("asname", ""),
            "reverse_dns": geo_data.get("reverse") or (internetdb.get("hostnames", [None])[0] if internetdb.get("hostnames") else "") or "None",
            "continent": geo_data.get("continent", ""),
            "country": geo_data.get("country", "Unknown Country"),
            "countryCode": geo_data.get("countryCode", "??"),
            "region": geo_data.get("regionName", ""),
            "city": geo_data.get("city", "Unknown City"),
            "zip": geo_data.get("zip", ""),
            "lat": geo_data.get("lat"),
            "lon": geo_data.get("lon"),
            "timezone": geo_data.get("timezone", ""),
            "currency": geo_data.get("currency", ""),
            "is_proxy": bool(geo_data.get("proxy", False)),
            "is_hosting": bool(geo_data.get("hosting", False)),
            "is_mobile": bool(geo_data.get("mobile", False)),
            "is_tor_node": is_tor_node,
            "is_tor_exit": is_tor_exit,
            "tor_relays": tor_relays,
            "shodan": {
                "ports": shodan_ports,
                "vulns": shodan_vulns,
                "cpes": internetdb.get("cpes", []),
                "hostnames": internetdb.get("hostnames", []),
                "tags": shodan_tags,
            },
            "rdap": rdap_info,
            "domain": geo_data.get("reverse") or geo_data.get("query", ip),
            "usageType": usage_str,
            "totalReports": len(matching_threats),
            "lastReportedAt": datetime.datetime.now().strftime("%Y-%m-%d %H:%M") if matching_threats else "Clean in local threat DB"
        }
    })

@app.route("/api/trends", methods=["GET"])
def api_get_trends():
    """Get full historical uptime, content change history, and fleet stability summary"""
    uptime_hist = load_json_file(os.path.join(WEB_DIR, "uptime_history.json"))
    change_hist = load_json_file(os.path.join(WEB_DIR, "change_history.json"))
    alert_hist = load_json_file(os.path.join(WEB_DIR, "alert_history.json"), {"all_alerts": []})

    total_tracked = len(uptime_hist)
    uptimes = [v.get("uptime_24h", 0.0) for v in uptime_hist.values() if isinstance(v, dict)]
    avg_uptime = round(sum(uptimes) / len(uptimes), 1) if uptimes else 0.0
    high_stability = sum(1 for u in uptimes if u > 75)
    volatile_count = sum(1 for u in uptimes if u <= 25)
    total_changes = sum(len(v.get("changes", [])) for v in change_hist.values() if isinstance(v, dict))

    return jsonify({
        "success": True,
        "uptime_history": uptime_hist,
        "change_history": change_hist,
        "alert_history": alert_hist.get("all_alerts", [])[-50:],
        "summary": {
            "total_tracked": total_tracked,
            "avg_uptime": avg_uptime,
            "high_stability": high_stability,
            "volatile_count": volatile_count,
            "total_changes": total_changes
        }
    })

@app.route("/api/alert-stats", methods=["GET"])
def api_get_alert_stats():
    """Get alert history metrics"""
    alerts_file = os.path.join(WEB_DIR, "alert_history.json")
    data = load_json_file(alerts_file, {"all_alerts": [], "last_alerts": {}})
    return jsonify({
        "success": True,
        "data": data
    })

# Serve static web files
@app.route("/<path:filename>")
def serve_static(filename):
    if os.path.exists(os.path.join(WEB_DIR, filename)):
        return send_from_directory(WEB_DIR, filename)
    return jsonify({"error": "File not found"}), 404

# Serve the main dashboard
@app.route("/")
def index():
    try:
        from dashboard_template import get_dashboard_html
        targets_resp = api_get_targets().get_json()
        status_resp = api_status().get_json()
        html = get_dashboard_html({
            "targets": targets_resp.get("targets", []),
            "categories": targets_resp.get("categories", []),
            "summary": status_resp.get("summary", {}),
            "last_scan": status_resp.get("last_scan", "--"),
            "tor_socks_online": status_resp.get("tor_socks_online", False)
        })
        return html
    except Exception as e:
        html_file = os.path.join(WEB_DIR, "index.html")
        if os.path.exists(html_file):
            with open(html_file, "r", encoding="utf-8") as f:
                return f.read()
        return f"<h1>Dark Web Observatory</h1><p>Error rendering dashboard: {e}</p>"

def daemonize_server():
    """Double-fork to create an independent detached daemon process"""
    try:
        if os.fork() > 0:
            sys.exit(0)
    except OSError as e:
        sys.exit(1)

    os.setsid()

    try:
        if os.fork() > 0:
            sys.exit(0)
    except OSError as e:
        sys.exit(1)

    sys.stdout.flush()
    sys.stderr.flush()

    log_dir = os.path.join(BASE_DIR, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "server.log")
    pid_file = os.path.join(log_dir, "server.pid")

    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))

    si = open(os.devnull, 'r')
    so = open(log_file, 'a+')
    os.dup2(si.fileno(), sys.stdin.fileno())
    os.dup2(so.fileno(), sys.stdout.fileno())
    os.dup2(so.fileno(), sys.stderr.fileno())

def run_server_instance(host, port):
    from werkzeug.serving import run_simple
    try:
        run_simple(host, port, app, threaded=True)
    except Exception as e:
        print(f"[!] Server instance on port {port} error: {e}", file=sys.stderr)

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Dark Web Observatory Full-Stack Server")
    parser.add_argument("--port", "-p", type=int, default=int(os.environ.get("PORT", 8080)), help="Primary port to listen on (default 8080)")
    parser.add_argument("--alt-port", type=int, default=5000, help="Secondary port for fallback (default 5000)")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface to bind to (default 0.0.0.0)")
    parser.add_argument("--daemon", "-d", action="store_true", help="Run as detached background daemon")
    args, _ = parser.parse_known_args()

    # Free ports from any conflicting stale servers
    try:
        import subprocess
        subprocess.run(["fuser", "-k", f"{args.port}/tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if args.alt_port and args.alt_port != args.port:
            subprocess.run(["fuser", "-k", f"{args.alt_port}/tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.5)
    except Exception:
        pass

    if args.daemon:
        daemonize_server()

    port = args.port
    alt_port = args.alt_port
    host = args.host

    print(f"\n============================================================")
    print(f"  DARK WEB OBSERVATORY — FULL-STACK INTEL SERVER")
    print(f"  Live UI & REST APIs: http://127.0.0.1:{port} (and http://127.0.0.1:{alt_port})")
    print(f"  Tor SOCKS Status:    {'🟢 ONLINE' if is_tor_online() else '🔴 OFFLINE (Start Tor for .onion scanning)'}")
    print(f"  Web Root Directory:  {WEB_DIR}")
    print(f"============================================================\n")

    # Start secondary listener on alt_port in background thread
    if alt_port and alt_port != port:
        alt_thread = threading.Thread(target=run_server_instance, args=(host, alt_port), daemon=True)
        alt_thread.start()

    # Run primary listener on main thread
    run_server_instance(host, port)
