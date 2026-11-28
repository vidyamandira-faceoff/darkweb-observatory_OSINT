# -*- coding: utf-8 -*-
"""
advanced_scanner.py  -- Dark Web Observatory
=============================================
All original features preserved:
  - Deep scan / IOC extraction
  - Content change detection
  - Uptime history (96-check rolling window)
  - Concurrent scanning
  - On-demand scan viewer
  - News feed integration
  - Timeout: 60s -> 15s  (onion sites respond fast or not at all)
  - Retries: removed      (a DOWN onion is DOWN, retries waste minutes)
  - Workers: 5 -> 25      (I/O-bound, safe to parallelise heavily)
  - Expanded TARGETS list (ransomware, leak sites, markets, CTI trackers)
  - remote_targets.py integration (alecmuffett + fastfire/deepdarkCTI)
  - Card-based sidebar dashboard replaces flat table
"""

import concurrent.futures
import datetime
import hashlib
import json
import os
import re
import time
import urllib3

import requests
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ── Config ────────────────────────────────────────────────────────────────────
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

WEB_DIR        = _get_web_dir()
OUTPUT_HTML    = os.path.join(WEB_DIR, "index.html")
OUTPUT_JSON    = os.path.join(WEB_DIR, "intelligence.json")
DEEP_SCAN_DB   = os.path.join(WEB_DIR, "deep_scan_results.json")
DEEP_SCAN_DIR  = os.path.join(WEB_DIR, "deep_scans")
UPTIME_HISTORY = os.path.join(WEB_DIR, "uptime_history.json")
CHANGE_HISTORY = os.path.join(WEB_DIR, "change_history.json")
PREVIOUS_STATUS= os.path.join(WEB_DIR, "previous_status.json")
NEWS_FEED_JSON = os.path.join(WEB_DIR, "news_feed.json")
SCAN_VIEWER    = os.path.join(WEB_DIR, "scan_viewer.html")

MAX_WORKERS    = 30   # I/O-bound -- safe to go high
REQUEST_TIMEOUT= 10   # seconds -- if it hasn't responded in 10s it's down
# No retries -- a DOWN onion is DOWN. Retries turn 15s into 45s per dead host.

PROXIES = {'http': 'socks5h://127.0.0.1:9050', 'https': 'socks5h://127.0.0.1:9050'}
HEADERS = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0'}

os.makedirs(DEEP_SCAN_DIR, exist_ok=True)

# ── Targets ───────────────────────────────────────────────────────────────────
# Categories must match manager.py dropdown:
#   news | search | social | government | forums | marketplace |
#   ransomware | leak_site | monitoring | intel | email | privacy | index

TARGETS = [
    {
        "name": "New York Times",
        "url": "https://nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion",
        "category": "news",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "The Guardian",
        "url": "https://www.guardian2zotagl6tmjucg3lrhxdk4dw3lhbqnkvvkywawy3oqfoprid.onion",
        "category": "news",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "ProPublica",
        "url": "https://p53lf57qovyuvwsc6xnrppyply3vtqm7l6pcobkmyqsiofyeznfu5uqd.onion",
        "category": "news",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "DarkNetLive",
        "url": "http://darkzzx4avcsuofgfez5zq75cqc4mprjvfqywo45dfcaxrwqg6qrlfid.onion",
        "category": "news",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "DuckDuckGo",
        "url": "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        "category": "search",
        "deep_scan": True,
        "risk": "low"
    },
    {
        "name": "Tor Project",
        "url": "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
        "category": "privacy",
        "deep_scan": True,
        "risk": "low"
    },
    {
        "name": "Deutsche Welle",
        "url": "https://www.dwnewsgngmhlplxy6o2twtfgjnrnjxbegbwqx6wnotdhkzt562tszfid.onion",
        "category": "news",
        "deep_scan": True,
        "risk": "low"
    },
    {
        "name": "Ahmia",
        "url": "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
        "category": "search",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Facebook",
        "url": "https://www.facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion",
        "category": "social",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Reddit",
        "url": "https://www.reddittorjg6rue252oqsxryoxengawnmo46qy4kyii5wtqnwfj4ooad.onion",
        "category": "social",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "CIA",
        "url": "https://ciadotgov4sjwlzihbbgxnqg3xiyrg7so2r2o3lt5wz5ypk4sxyjstad.onion",
        "category": "government",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Tor Project",
        "url": "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/index.html",
        "category": "privacy",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Riseup",
        "url": "http://vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion",
        "category": "privacy",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "OnionShare",
        "url": "http://lldan5gahapx5k7iafb3s4ikijc4ni7gx5iywdflkba5y2ezyg6sjgyd.onion",
        "category": "privacy",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Mail2Tor",
        "url": "http://mail2torjgmxgexntbrmhvgluavhj7ouul5yar6ylbvjkxwqf6ixkwyd.onion",
        "category": "email",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Elude Mail",
        "url": "http://eludemailxhnqzfmxehy3bk5guyhlxbunfyhkcksv4gvx6d3wcf6smad.onion",
        "category": "email",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "Hidden Wiki",
        "url": "http://bfbzii56g2brpsg3a6hng45noo4lnby3ux5sgvpd53dyzpu3cre35ryd.onion",
        "category": "index",
        "deep_scan": False,
        "risk": "medium"
    },
    {
        "name": "OnionLinks",
        "url": "http://s4k4ceiapwwgcm3mkb6e4diqecpo7kvdnfr5gg7sph7jjppqkvwwqtyd.onion",
        "category": "index",
        "deep_scan": False,
        "risk": "medium"
    },
    {
        "name": "Dread",
        "url": "http://dreadytofatroptsdj6io7l3xptbet6onoyno2yv7jicoxknyazubrad.onion",
        "category": "forums",
        "deep_scan": True,
        "risk": "medium"
    },
    {
        "name": "DefCon Forums",
        "url": "https://ezdhgsy2aw7zg54z6dqsutrduhl22moami5zv2zt6urr6vub7gs6wfad.onion",
        "category": "forums",
        "deep_scan": False,
        "risk": "low"
    },
    {
        "name": "RAMP Forum",
        "url": "http://rampjcdlqvgkoz5oywutpo6ggl7g6tvddysustfl6qzhr5osr24xxqqd.onion",
        "category": "forums",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "Best Carding World",
        "url": "http://bestteermb42clir6ux7xm76d4jjodh3fpahjqgbddbmfrgp4skg2wqd.onion/",
        "category": "forums",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "RansomWiki",
        "url": "http://ransomwr3tsydeii4q43vazm7wofla5ujdajquitomtd47cxjtfgwyyd.onion",
        "category": "intel",
        "deep_scan": False,
        "risk": "medium"
    },
    {
        "name": "RansomWiki Mirror",
        "url": "http://ranswikiif2mir7mnnscyrsvppxmwwqrvc43fhtddvtnmhedkj4hopyd.onion",
        "category": "intel",
        "deep_scan": False,
        "risk": "medium"
    },
    {
        "name": "Qilin",
        "url": "http://ijzn3sicrcy7guixkzjkib4ukbiilwc3xhnmby4mcbccnsd7j2rekvqd.onion/",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "LockBit",
        "url": "http://lockbitapyx2kr5b7ma7qn6ziwqgbrij2czhcbojuxmgnwpkgv2yx2yd.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "CLOP",
        "url": "http://santat7kpllt6iyvqbr7q4amdv6dzrh6paatvyrzl7ry3zm72zigf4ad.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "BlackCat/ALPHV",
        "url": "http://alphvmmm27o3abo3r2mlmjrpdmzle3rykajqc5xsj7j7ejksbpsa36ad.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "Akira",
        "url": "http://akiral2iz6a7qgd3ayp3l6yub7xx2uep76idk3u2kollpj5z3z636bad.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "BianLian",
        "url": "http://bianlianlbc5an4kgnay3opdemgcryg2kpfcbgczopmm3dnbz3uaunad.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "RansomHub",
        "url": "http://ransomxifxwc5eteopdobynonjctkxxvap77yqifu2emfbecgbqdw6qd.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "Cicada3301",
        "url": "http://cicadabv7vicyvgz5khl7v2x5yygcgow7ryy6yppwmxii4eoobdaztqd.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "0APT",
        "url": "http://oaptxiyisljt2kv3we2we34kuudmqda7f2geffoylzpeo7ourhtz4dad.onion",
        "category": "ransomware",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "BreachForums",
        "url": "http://breachforumsn55bgkuukf5zthzxzpqqwk2nttwe5qeqmilkiqvnlgqd.onion",
        "category": "leak_site",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "DarkWebLink",
        "url": "http://dwltorbltw3tdjskxn23j2mwz2f4q25j4ninl5bdvttiy4xb6cqzikid.onion",
        "category": "marketplace",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "Dark Zone",
        "url": "http://darkzonzfz7l4ophqzo5as5xv5y6ufjztrkjsqjmlvxjs6j2a4ito7yd.onion",
        "category": "marketplace",
        "deep_scan": True,
        "risk": "high"
    },
    {
        "name": "Dark Web Observatory",
        "url": "http://u6q3zfc2i4w3dkjkpawbpgigkfthn7xebqhnpkzd7bufbysmpdud24ad.onion/",
        "category": "monitoring",
        "deep_scan": True,
        "risk": "low"
    },
]


# ── Utilities ─────────────────────────────────────────────────────────────────
def load_json(p):
    if not os.path.exists(p):
        return {}
    try:
        with open(p) as f:
            return json.load(f)
    except Exception:
        return {}


def save_json(p, d):
    try:
        with open(p, 'w') as f:
            json.dump(d, f, indent=2)
    except Exception as e:
        print(f"[!] Error saving {p}: {e}")


def sanitize_filename(n):
    return re.sub(r'[^a-zA-Z0-9_-]', '_', n).lower()


# ── Uptime / sparkline ────────────────────────────────────────────────────────
def update_uptime(name, status, history_dict=None):
    h = history_dict if history_dict is not None else load_json(UPTIME_HISTORY)
    if name not in h:
        h[name] = {'checks': []}
    h[name]['checks'].append({'ts': datetime.datetime.now().isoformat(), 'up': 'UP' in str(status)})
    h[name]['checks'] = h[name]['checks'][-96:]
    checks = h[name]['checks']
    val = round((sum(1 for c in checks if c['up']) / len(checks)) * 100, 1) if checks else 0.0
    h[name]['uptime_24h'] = val
    if history_dict is None:
        save_json(UPTIME_HISTORY, h)
    return val


def get_sparkline(name):
    h = load_json(UPTIME_HISTORY)
    checks = h.get(name, {}).get('checks', [])[-12:]
    if not checks:
        return '<span style="color:#333">· · ·</span>'
    dots = []
    for c in checks:
        if c.get('up'):
            dots.append('<span style="color:#00ff00">●</span>')
        else:
            dots.append('<span style="color:#ff3333">●</span>')
    return ''.join(dots)


# ── Change detection ──────────────────────────────────────────────────────────
def detect_changes(name, curr_hash, curr_tech, history_dict=None):
    h = history_dict if history_dict is not None else load_json(CHANGE_HISTORY)
    ts = datetime.datetime.now().isoformat()
    if name not in h:
        h[name] = {'last_hash': curr_hash, 'last_technologies': curr_tech,
                   'last_changed': ts, 'changes': []}
        if history_dict is None:
            save_json(CHANGE_HISTORY, h)
        return {'changed': False, 'last_changed': ts}
    prev = h[name]
    changes = []
    if prev.get('last_hash') != curr_hash:
        changes.append('content')
    if changes:
        prev['changes'].append({'timestamp': ts, 'type': changes})
        prev['last_hash'] = curr_hash
        prev['last_changed'] = ts
        if history_dict is None:
            save_json(CHANGE_HISTORY, h)
        return {'changed': True, 'change_type': ', '.join(changes), 'last_changed': ts}
    return {'changed': False, 'last_changed': prev.get('last_changed')}


# ── Deep scan ─────────────────────────────────────────────────────────────────
def perform_deep_scan(url, resp):
    html = resp.text
    try:
        from advanced_ioc_extractor import extract_all_advanced_iocs
        from on_demand_scan import detect_technologies
        soup = BeautifulSoup(html, 'html.parser')
        adv = extract_all_advanced_iocs(html)
        crypto = adv.get('crypto_addresses', {})
        techs = detect_technologies(html, resp.headers, soup)
        return {
            'emails': adv.get('emails', []),
            'bitcoin': crypto.get('bitcoin', []),
            'ethereum': crypto.get('ethereum', []),
            'monero': crypto.get('monero', []),
            'litecoin': crypto.get('litecoin', []),
            'onions': sorted({o.lower() for o in re.findall(r'[a-z2-7]{16,56}\.onion', html, re.I) if o.lower() not in url.lower()})[:50],
            'ipv4': adv.get('ipv4_addresses', []),
            'domains': adv.get('clearnet_domains', []),
            'telegram': adv.get('telegram_handles', []),
            'cves': adv.get('cve_ids', []),
            'server': resp.headers.get('Server', 'Unknown'),
            'technologies': techs,
            'hash': hashlib.md5(html.encode(errors='ignore')).hexdigest(),
            'forms': len(re.findall(r'<form', html, re.I)),
        }
    except Exception:
        return {
            'emails': [],
            'bitcoin': [],
            'onions': sorted({o.lower() for o in re.findall(r'[a-z2-7]{16,56}\.onion', html, re.I) if o.lower() not in url.lower()})[:50],
            'server': resp.headers.get('Server', 'Unknown'),
            'technologies': ['WordPress'] if 'wp-content' in html else [],
            'hash': hashlib.md5(html.encode(errors='ignore')).hexdigest(),
            'forms': len(re.findall(r'<form', html, re.I)),
        }


# ── Scanner ───────────────────────────────────────────────────────────────────
def extract_page_title(html):
    try:
        soup = BeautifulSoup(html, 'html.parser')
        if soup.title:
            t = soup.title.get_text(" ", strip=True)
            if t:
                return t[:90]
        og = soup.find('meta', property='og:title')
        if og and og.get('content'):
            return og['content'].strip()[:90]
    except Exception:
        pass
    try:
        m = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        if m:
            return m.group(1).strip()[:90]
    except Exception:
        pass
    return "No Title Metadata"


def check_site(t):
    """
    Single attempt, 15s timeout.
    No retries -- dead onion sites waste far more time on retry than they're worth.
    """
    try:
        s = time.time()
        r = requests.get(
            t['url'], proxies=PROXIES, headers=HEADERS,
            timeout=REQUEST_TIMEOUT, verify=False, allow_redirects=True,
        )
        lat  = round(time.time() - s, 2)
        code = r.status_code
        if 200 <= code < 300:
            status, color = 'UP', 'green'
        elif code == 403:
            status, color = 'UP (Blocked)', 'orange'
        elif code == 429:
            status, color = 'UP (Rate-limited)', 'orange'
        else:
            status, color = f'HTTP {code}', 'orange'
        res = {
            'status': status, 'latency': f"{lat}s", 'color': color,
            'title':  extract_page_title(r.text),
            'server': r.headers.get('Server', '-'),
            'deep_data': None,
        }
        if t.get('deep_scan'):
            res['deep_data'] = perform_deep_scan(t['url'], r)
        return res
    except requests.exceptions.ConnectionError:
        return {'status': 'DOWN', 'latency': '-', 'color': 'red', 'title': 'Connection Failed', 'server': '-', 'deep_data': None}
    except requests.exceptions.Timeout:
        return {'status': 'DOWN', 'latency': f'>{REQUEST_TIMEOUT}s', 'color': 'red', 'title': 'Timed Out', 'server': '-', 'deep_data': None}
    except Exception as e:
        return {'status': 'DOWN', 'latency': '-', 'color': 'red', 'title': str(e)[:50], 'server': '-', 'deep_data': None}


def scan_wrapper(t):
    print(f"  > {t['name']}")
    return t, check_site(t)


# ── Scan viewer (unchanged from original) ─────────────────────────────────────
def create_scan_viewer():
    html = r"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Deep Scan | Active Workspace</title>
    <style>
        body { font-family:'Courier New',monospace; background:#0d0d0d; color:#e0e0e0; padding:40px; }
        .box { background:#111; padding:20px; border:1px solid #333; margin-top:20px; border-left:4px solid #00aaff; }
        h1 { color:#00ff00; border-bottom:1px solid #333; padding-bottom:10px; }
        .stat { display:inline-block; margin-right:30px; }
        .val { font-size:2em; font-weight:bold; color:#fff; }
        .label { color:#888; font-size:0.8em; }
        .item { padding:8px 0; border-bottom:1px solid #222; font-size:0.9em; }
        .sec-header { color:#ffa500; font-weight:bold; margin-top:15px; border-bottom:1px solid #444; }
    </style>
</head>
<body>
    <h1 id="status">🚀 Initializing Deep Scan...</h1>
    <div id="target" style="color:#888;"></div>
    <div id="results"></div>
    <script>
        const params = new URLSearchParams(window.location.search);
        const url = params.get('url');
        document.getElementById('target').innerText = 'TARGET: ' + url;
        fetch('/api/scan', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ url: url })
        }).then(r => r.json()).then(d => {
            if(!d.success && d.error) {
                document.getElementById('status').innerText = "SCAN FAILED";
                document.getElementById('status').style.color = "#ff3333";
                document.getElementById('results').innerHTML = `<p>${d.error}</p>`;
            } else {
                document.getElementById('status').innerText = "✓ SCAN COMPLETE";
                const em = d.emails || (d.total_iocs ? d.total_iocs.emails : []);
                const btc = d.bitcoin_addresses || d.bitcoin || (d.total_iocs ? d.total_iocs.btc : []);
                const onions = d.linked_onions || [];
                let content = '';
                if(em.length > 0) content += '<div class="sec-header">EMAILS</div>' + em.map(e=>`<div class="item" style="color:#f33">@ ${e}</div>`).join('');
                if(btc.length > 0) content += '<div class="sec-header">BITCOIN</div>' + btc.map(b=>`<div class="item" style="color:#fa0">BTC: ${b}</div>`).join('');
                if(onions.length > 0) content += '<div class="sec-header">LINKED ONIONS</div>' + onions.map(o=>`<div class="item" style="color:#0af">→ ${o}</div>`).join('');
                if(!content) content = '<div class="item">No specific IOCs found.</div>';
                document.getElementById('results').innerHTML = `
                    <div class="box">
                        <div class="stat"><div class="label">HTTP</div><div class="val" style="color:#0f0">${d.http_code || 200}</div></div>
                        <div class="stat"><div class="label">EMAILS</div><div class="val" style="color:${em.length>0?'#f33':'#0f0'}">${em.length}</div></div>
                        <div class="stat"><div class="label">BITCOIN</div><div class="val" style="color:${btc.length>0?'#fa0':'#0f0'}">${btc.length}</div></div>
                    </div>
                    <div class="box">${content}</div>`;
            }
        }).catch(err => {
            document.getElementById('status').innerText = "NETWORK ERROR";
            document.getElementById('status').style.color = "#ff3333";
            document.getElementById('results').innerHTML = `<p>Failed to connect to backend: ${err.message}</p>`;
        });
    </script>
</body>
</html>"""
    with open(SCAN_VIEWER, 'w') as f:
        f.write(html)


# ── Category colours ──────────────────────────────────────────────────────────
CAT_COLORS = {
    "news":        "#daa520",
    "search":      "#3cb371",
    "social":      "#20b2aa",
    "government":  "#4169e1",
    "privacy":     "#7b68ee",
    "email":       "#9370db",
    "index":       "#708090",
    "forums":      "#cd853f",
    "intel":       "#00ced1",
    "ransomware":  "#dc143c",
    "leak_site":   "#b22222",
    "marketplace": "#ff8c00",
    "monitoring":  "#2e8b57",
}
RISK_ICON = {"low": "🟢", "medium": "🟡", "high": "🔴"}


def _badge(category):
    color = CAT_COLORS.get(category, "#555")
    return (f'<span style="background:{color};color:#fff;border-radius:3px;'
            f'padding:2px 6px;font-size:0.72em;white-space:nowrap">{category}</span>')


def _status_cls(status):
    if "UP" in status:  return "status-UP"
    if status == "DOWN": return "status-DOWN"
    return "status-OTHER"


# ── Dashboard ─────────────────────────────────────────────────────────────────

def generate_report(targets_override=None, include_remote=True):
    create_scan_viewer()
    ts_str  = datetime.datetime.now().strftime("%Y-%m-%d %H:%M %Z")
    if targets_override is not None:
        targets = targets_override
    elif include_remote:
        try:
            from remote_targets import fetch_and_merge, merge_with_local
            remote = fetch_and_merge(force=False)
            targets = merge_with_local(TARGETS, remote)
        except Exception as e:
            print(f"[!] Remote merge fallback ({e}) -- using local TARGETS")
            targets = TARGETS
    else:
        targets = TARGETS

    print(f"[*] Scanning {len(targets)} targets with {MAX_WORKERS} workers (timeout={REQUEST_TIMEOUT}s)...")

    all_results = []
    deep_data   = load_json(DEEP_SCAN_DB)
    uptime_hist = load_json(UPTIME_HISTORY)
    change_hist = load_json(CHANGE_HISTORY)

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(scan_wrapper, t): t for t in targets}
        for idx_done, f in enumerate(concurrent.futures.as_completed(futures), 1):
            t, r = f.result()
            name = t['name']
            chg  = {'changed': False}

            if r['deep_data']:
                deep_data[name] = r['deep_data']
                chg = detect_changes(name, r['deep_data']['hash'], r['deep_data'].get('technologies', []), history_dict=change_hist)

            uptime   = update_uptime(name, r['status'], history_dict=uptime_hist)
            l_change = chg.get('last_changed', change_hist.get(name, {}).get('last_changed', '-'))
            if l_change and l_change != '-':
                l_change = l_change[5:16].replace('T', ' ')

            all_results.append({
                'name':              name,
                'url':               t['url'],
                'category':          t.get('category', 'other'),
                'risk':              t.get('risk', 'low'),
                'result':            r,
                'deep_scan_enabled': t.get('deep_scan', False),
                'uptime_24h':        uptime,
                'last_changed':      l_change,
                'known_status':      t.get('known_status', ''),
                'source':            t.get('source', ''),
            })

            # Periodic checkpoint save every 50 targets so UI sees live incremental results
            if idx_done % 50 == 0:
                save_json(UPTIME_HISTORY, uptime_hist)
                save_json(CHANGE_HISTORY, change_hist)
                save_json(DEEP_SCAN_DB, deep_data)
                up_now = sum(1 for x in all_results if 'UP' in x['result']['status'])
                down_now = sum(1 for x in all_results if x['result']['status'] == 'DOWN')
                save_json(OUTPUT_JSON, {
                    "timestamp": ts_str,
                    "last_updated": datetime.datetime.now().isoformat(),
                    "metrics": {
                        "total": len(targets),
                        "up": up_now,
                        "down": down_now,
                        "deep_scanned": sum(1 for x in all_results if x['deep_scan_enabled']),
                        "total_iocs": sum(len(d.get('emails', [])) + len(d.get('bitcoin', [])) for d in deep_data.values()),
                        "emails": sum(len(d.get('emails', [])) for d in deep_data.values()),
                        "bitcoin": sum(len(d.get('bitcoin', [])) for d in deep_data.values()),
                    },
                    "targets": all_results
                })

    save_json(UPTIME_HISTORY, uptime_hist)
    save_json(CHANGE_HISTORY, change_hist)
    save_json(DEEP_SCAN_DB, deep_data)

    # Deep scan sub-pages
    for n, d in deep_data.items():
        with open(f"{DEEP_SCAN_DIR}/{sanitize_filename(n)}.html", 'w') as fh:
            fh.write(
                f"<html><body style='background:#111;color:#ccc;font-family:monospace;padding:20px'>"
                f"<h1>{n}</h1><p>Generated: {ts_str}</p>"
                f"<div style='background:#000;padding:20px;border:1px solid #333'>"
                f"<h3>Emails</h3>{len(d.get('emails', []))} found<br>"
                f"<h3>Bitcoin</h3>{len(d.get('bitcoin', []))} found</div></body></html>"
            )

    # Metrics
    tot      = len(targets)
    up       = sum(1 for x in all_results if 'UP' in x['result']['status'])
    down     = sum(1 for x in all_results if x['result']['status'] == 'DOWN')
    deep_act = sum(1 for x in all_results if x['deep_scan_enabled'])
    iocs     = sum(len(d.get('emails', [])) + len(d.get('bitcoin', [])) for d in deep_data.values())
    em_cnt   = sum(len(d.get('emails', [])) for d in deep_data.values())
    btc_cnt  = sum(len(d.get('bitcoin', [])) for d in deep_data.values())

    print(f"[+] Scan complete: {up} UP / {down} DOWN / {tot-up-down} other out of {tot}")

    # Save intelligence.json
    save_json(OUTPUT_JSON, {
        "timestamp": ts_str,
        "last_updated": datetime.datetime.now().isoformat(),
        "metrics": {
            "total": tot,
            "up": up,
            "down": down,
            "deep_scanned": deep_act,
            "total_iocs": iocs,
            "emails": em_cnt,
            "bitcoin": btc_cnt,
        },
        "targets": all_results
    })

    # Generate Modern Responsive Dashboard
    try:
        from dashboard_template import get_dashboard_html
        uptime_hist = load_json(UPTIME_HISTORY)
        enriched_targets = []
        for idx, row in enumerate(all_results):
            res = row['result']
            d_entry = deep_data.get(row['name'], {})
            em = len(d_entry.get('emails', []))
            btc = len(d_entry.get('bitcoin', []))
            u_info = uptime_hist.get(row['name'], {})
            checks = u_info.get('checks', [])[-12:]
            spark_dots = ['UP' if c.get('up') else 'DOWN' for c in checks]
            enriched_targets.append({
                'id': idx,
                'name': row['name'],
                'url': row['url'],
                'category': row['category'],
                'risk': row['risk'],
                'deep_scan': row['deep_scan_enabled'],
                'status': res['status'],
                'latency': res['latency'],
                'uptime_24h': row['uptime_24h'],
                'sparkline': spark_dots,
                'last_changed': row['last_changed'],
                'has_deep_data': bool(d_entry),
                'iocs_count': em + btc,
                'emails_count': em,
                'btc_count': btc
            })

        is_tor_up = False
        try:
            import socket
            _s = socket.socket()
            _s.settimeout(0.5)
            is_tor_up = (_s.connect_ex(('127.0.0.1', 9050)) == 0)
            _s.close()
        except Exception:
            pass

        dashboard_html = get_dashboard_html({
            'targets': enriched_targets,
            'categories': sorted(list(set(r['category'] for r in all_results))),
            'summary': {
                'total_targets': tot,
                'up': up,
                'down': down,
                'deep_scanned': deep_act,
                'total_iocs': iocs,
                'total_emails': em_cnt,
                'total_btc': btc_cnt
            },
            'last_scan': ts_str,
            'tor_socks_online': is_tor_up
        })
        with open(OUTPUT_HTML, 'w', encoding='utf-8') as f:
            f.write(dashboard_html)
        print(f"[+] Modern dashboard generated: {OUTPUT_HTML}")
    except Exception as e:
        print(f"[!] Dashboard template error: {e}")

    # Downstream modules
    print("[*] Triggering aggregators...")
    try:
        from news_feed_aggregator import aggregate_news_feed
        aggregate_news_feed()
    except Exception as e:
        print(f"[!] News feed error: {e}")
    try:
        from threat_feed_aggregator import aggregate_all_feeds
        aggregate_all_feeds()
    except Exception as e:
        print(f"[!] Threat feed error: {e}")
    try:
        from generate_alert_stats import generate_alert_statistics
        generate_alert_statistics()
    except Exception as e:
        print(f"[!] Alert stats error: {e}")
    try:
        from generate_historical_trends import generate_historical_trends
        generate_historical_trends()
    except Exception as e:
        print(f"[!] Trend stats error: {e}")


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Dark Web Observatory Scanner")
    parser.add_argument("--fetch-remote", action="store_true",
                        help="Force refresh remote CTI target feeds")
    args = parser.parse_args()

    try:
        from remote_targets import fetch_and_merge, merge_with_local
        print("[*] Loading remote CTI feeds...")
        remote  = fetch_and_merge(force=args.fetch_remote)
        targets = merge_with_local(TARGETS, remote)
    except ImportError:
        print("[!] remote_targets.py not found — using local TARGETS only")
        targets = TARGETS
    except Exception as e:
        print(f"[!] Remote merge failed ({e}) — using local TARGETS only")
        targets = TARGETS

    generate_report(targets_override=targets)
