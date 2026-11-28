import concurrent.futures
import os
import requests
import json
from datetime import datetime

# Output files
def _get_web_dir():
    custom = os.environ.get("WEB_ROOT")
    if custom:
        os.makedirs(custom, exist_ok=True)
        return custom
    if os.path.exists("/var/www/html") and os.access("/var/www/html", os.W_OK):
        return "/var/www/html"
    fallback = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
    os.makedirs(fallback, exist_ok=True)
    return fallback

WEB_DIR = _get_web_dir()
FEED_DATABASE = os.path.join(WEB_DIR, "threat_feeds.json")
FEED_DASHBOARD = os.path.join(WEB_DIR, "threat_feeds.html")

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0'
}

# Active real-world open threat intelligence feeds (no API keys required)
FEEDS = {
    'urlhaus': {
        'name': 'OpenPhish Community Feed (Malicious URLs)',
        'url': 'https://openphish.com/feed.txt',
        'type': 'txt',
        'description': 'Live phishing & malware distribution URLs',
        'category': 'malware_urls'
    },
    'threatfox': {
        'name': 'Emerging Threats + CINS Army IOCs',
        'url': 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt',
        'secondary_url': 'https://cinsscore.com/list/ci-badguys.txt',
        'type': 'txt',
        'description': 'Active compromised hosts, scanners & attacker IPs',
        'category': 'mixed_iocs'
    },
    'feodotracker': {
        'name': 'Feodo Tracker (Abuse.ch)',
        'url': 'https://feodotracker.abuse.ch/downloads/ipblocklist.csv',
        'type': 'csv',
        'description': 'Botnet C2 IP addresses',
        'category': 'c2_ips'
    },
    'sslbl': {
        'name': 'SSL Blacklist (Abuse.ch)',
        'url': 'https://sslbl.abuse.ch/blacklist/sslblacklist.csv',
        'type': 'csv',
        'description': 'Malicious SSL certificates (C2 infrastructure)',
        'category': 'ssl_certs'
    },
    'cisa_kev': {
        'name': 'CISA Known Exploited Vulnerabilities (KEV)',
        'url': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'type': 'json',
        'description': 'Actively exploited CVEs tracked by US-CERT / CISA',
        'category': 'exploited_cves'
    }
}


def fetch_urlhaus_feed():
    """Fetch ALL live phishing / malware distribution URLs from OpenPhish."""
    try:
        print("  [*] Fetching malware/phishing distribution URLs...")
        resp = requests.get(FEEDS['urlhaus']['url'], headers=HEADERS, timeout=25)
        resp.raise_for_status()

        lines = [line.strip() for line in resp.text.splitlines() if line.strip() and not line.startswith('#')]
        threats = []
        today = datetime.now().strftime("%Y-%m-%d")
        for idx, line in enumerate(lines[:1000]):
            threats.append({
                'id': str(idx + 1),
                'date_added': today,
                'url': line,
                'url_status': 'online',
                'threat': 'Phishing / Malware Distribution',
                'threat_type': 'Malware / Phishing URL',
                'tags': 'malware,phishing',
                'source': 'OpenPhish Live'
            })

        print(f"    [+] Retrieved {len(threats)} malware/phishing URLs")
        return threats
    except Exception as e:
        print(f"    [!] Failed to fetch malware URLs: {e}")
        return []


def fetch_threatfox_feed():
    """Fetch ALL active compromised hosts & malicious attacker IPs (Emerging Threats + CINS Army)."""
    threats = []
    seen_ips = set()
    today = datetime.now().strftime("%Y-%m-%d")

    sources = [
        (FEEDS['threatfox']['url'], 'Compromised Host / C2', 'Emerging Threats Compromised IPs', '95'),
        (FEEDS['threatfox']['secondary_url'], 'Active Attacker / Threat Actor', 'CINS Army Badguys List', '85'),
    ]
    for src_url, threat_type, malware_label, conf in sources:
        try:
            print(f"  [*] Fetching {malware_label}...")
            resp = requests.get(src_url, headers=HEADERS, timeout=25)
            resp.raise_for_status()
            lines = [line.strip() for line in resp.text.splitlines() if line.strip() and not line.startswith('#')]
            for line in lines:
                ip = line.split()[0].strip()
                if ip in seen_ips:
                    continue
                seen_ips.add(ip)
                threats.append({
                    'id': str(len(threats) + 1),
                    'date_added': today,
                    'ioc': ip,
                    'ioc_type': 'ip:port' if ':' in ip else 'ip',
                    'threat_type': threat_type,
                    'malware': malware_label,
                    'malware_printable': malware_label,
                    'confidence': conf,
                    'source': malware_label
                })
                if len(threats) >= 2500:
                    break
        except Exception as e:
            print(f"    [!] Failed to fetch {malware_label}: {e}")

    print(f"    [+] Retrieved {len(threats)} active compromised/attacker IOCs")
    return threats


def fetch_feodotracker_feed():
    """Fetch ALL Feodo Tracker botnet C2 IPs."""
    try:
        print("  [*] Fetching Feodo Tracker feed...")
        resp = requests.get(FEEDS['feodotracker']['url'], headers=HEADERS, timeout=30)
        resp.raise_for_status()

        lines = resp.text.strip().splitlines()
        data_lines = [line for line in lines if line.strip() and not line.startswith('#')]

        threats = []
        for line in data_lines:
            try:
                parts = [p.strip().strip('"') for p in line.split(',')]
                if not parts or parts[0].lower() in ('first_seen_utc', 'first_seen'):
                    continue
                if len(parts) >= 3:
                    ip_val = parts[1] if len(parts) > 1 else parts[0]
                    malware_val = parts[4] if len(parts) > 4 and parts[4] else 'Feodo Botnet C2'
                    threats.append({
                        'date_added': parts[0],
                        'ip': ip_val,
                        'ip_address': ip_val,
                        'port': parts[2] if len(parts) > 2 else 'N/A',
                        'status': parts[3] if len(parts) > 3 else 'online',
                        'malware': malware_val,
                        'source': 'Feodo Tracker (Abuse.ch)'
                    })
            except Exception:
                continue

        print(f"    [+] Retrieved {len(threats)} C2 IPs")
        return threats
    except Exception as e:
        print(f"    [!] Failed to fetch Feodo Tracker: {e}")
        return []


def fetch_sslbl_feed():
    """Fetch recent malicious SSL certificates from Abuse.ch SSL Blacklist (newest first)."""
    try:
        print("  [*] Fetching SSL Blacklist feed...")
        resp = requests.get(FEEDS['sslbl']['url'], headers=HEADERS, timeout=45)
        resp.raise_for_status()

        lines = resp.text.strip().splitlines()
        data_lines = [line for line in lines if line.strip() and not line.startswith('#')]

        threats = []
        for line in data_lines:
            try:
                parts = [p.strip().strip('"') for p in line.split(',')]
                if not parts or parts[0].lower().startswith('listingdate'):
                    continue
                if len(parts) >= 2:
                    threats.append({
                        'date_added': parts[0],
                        'sha1_hash': parts[1],
                        'reason': parts[2] if len(parts) > 2 else 'Malicious SSL C2',
                        'source': 'SSL Blacklist (Abuse.ch)'
                    })
                    if len(threats) >= 1000:
                        break
            except Exception:
                continue

        print(f"    [+] Retrieved {len(threats)} SSL threats")
        return threats
    except Exception as e:
        print(f"    [!] Failed to fetch SSL Blacklist: {e}")
        return []


def fetch_cisa_kev_feed():
    """Fetch recent CISA Known Exploited Vulnerabilities (KEV) actively exploited in the wild."""
    try:
        print("  [*] Fetching CISA Known Exploited Vulnerabilities (KEV)...")
        resp = requests.get(FEEDS['cisa_kev']['url'], headers=HEADERS, timeout=30)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get('vulnerabilities', [])
        vulns.sort(key=lambda v: v.get('dateAdded', ''), reverse=True)

        threats = []
        for v in vulns[:500]:
            threats.append({
                'cve_id': v.get('cveID', 'N/A'),
                'date_added': v.get('dateAdded', 'N/A'),
                'vendor': v.get('vendorProject', 'Unknown'),
                'product': v.get('product', 'Unknown'),
                'name': v.get('vulnerabilityName', ''),
                'description': v.get('shortDescription', '')[:220],
                'ransomware_use': v.get('knownRansomwareCampaignUse', 'Unknown'),
                'due_date': v.get('dueDate', ''),
                'source': 'CISA KEV'
            })

        print(f"    [+] Retrieved {len(threats)} actively exploited CVEs (out of {len(vulns)} total)")
        return threats
    except Exception as e:
        print(f"    [!] Failed to fetch CISA KEV: {e}")
        return []


def aggregate_all_feeds():
    """Fetch all threat feeds concurrently."""
    print("[*] Starting parallel threat feed aggregation...")

    tasks = {
        'urlhaus': fetch_urlhaus_feed,
        'threatfox': fetch_threatfox_feed,
        'feodotracker': fetch_feodotracker_feed,
        'sslbl': fetch_sslbl_feed,
        'cisa_kev': fetch_cisa_kev_feed,
    }
    all_feeds = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        fut_map = {ex.submit(fn): key for key, fn in tasks.items()}
        for fut in concurrent.futures.as_completed(fut_map):
            key = fut_map[fut]
            try:
                all_feeds[key] = fut.result()
            except Exception as e:
                print(f"  [!] Feed {key} failed: {e}")
                all_feeds[key] = []

    total_threats = sum(len(threats) for threats in all_feeds.values())

    feed_data = {
        'last_updated': datetime.now().isoformat(),
        'total_threats': total_threats,
        'feeds': all_feeds,
        'feed_info': FEEDS
    }

    try:
        with open(FEED_DATABASE, 'w', encoding='utf-8') as f:
            json.dump(feed_data, f, indent=2)
        print(f"[+] Saved threat feed database: {total_threats} total threats")
    except Exception as e:
        print(f"[!] Failed to save feed database: {e}")

    return feed_data


def generate_feed_dashboard(feed_data):
    """Generate static threat feed dashboard HTML."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_threats = feed_data['total_threats']

    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Public Threat Intelligence Feeds - Dark Web Observatory</title>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: 'Courier New', monospace; background: #0d0d0d; color: #e0e0e0; padding: 20px; }}
        h1 {{ color: #00ff00; text-transform: uppercase; border-bottom: 2px solid #333; padding-bottom: 10px; }}
        .back-link {{ color: #00aaff; text-decoration: none; }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 20px 0; }}
        .summary-box {{ background: #1a1a1a; padding: 16px; border-left: 4px solid #ff3333; }}
        .summary-label {{ color: #888; font-size: 0.85em; text-transform: uppercase; }}
        .summary-value {{ color: #ff3333; font-size: 1.8em; font-weight: bold; margin-top: 4px; }}
        table {{ border-collapse: collapse; width: 100%; margin-top: 10px; font-size: 0.85em; }}
        th, td {{ border: 1px solid #333; padding: 8px; text-align: left; }}
        th {{ background: #0a0a0a; color: #fff; }}
    </style>
</head>
<body>
    <h1>Public Threat Intelligence Feeds ({total_threats} indicators)</h1>
    <p><a href="index.html" class="back-link">&larr; Back to Dashboard</a> | Last Updated: {timestamp}</p>
    <div class="summary-grid">
        <div class="summary-box"><div class="summary-label">Malware URLs</div><div class="summary-value">{len(feed_data['feeds'].get('urlhaus', []))}</div></div>
        <div class="summary-box"><div class="summary-label">Attacker / C2 IPs</div><div class="summary-value">{len(feed_data['feeds'].get('threatfox', []))}</div></div>
        <div class="summary-box"><div class="summary-label">Feodo Botnet C2s</div><div class="summary-value">{len(feed_data['feeds'].get('feodotracker', []))}</div></div>
        <div class="summary-box"><div class="summary-label">Malicious SSL Certs</div><div class="summary-value">{len(feed_data['feeds'].get('sslbl', []))}</div></div>
        <div class="summary-box"><div class="summary-label">CISA KEV CVEs</div><div class="summary-value">{len(feed_data['feeds'].get('cisa_kev', []))}</div></div>
    </div>
</body>
</html>"""

    try:
        with open(FEED_DASHBOARD, 'w', encoding='utf-8') as f:
            f.write(html)
        print(f"[+] Threat feed dashboard generated: {FEED_DASHBOARD}")
    except Exception as e:
        print(f"[!] Failed to generate dashboard: {e}")


if __name__ == "__main__":
    data = aggregate_all_feeds()
    generate_feed_dashboard(data)
    print("\n[+] Threat feed aggregation complete!")
