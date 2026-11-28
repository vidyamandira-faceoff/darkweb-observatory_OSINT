# -*- coding: utf-8 -*-
"""
remote_targets.py
=================
Fetches and merges real-world .onion target lists from multiple live CTI repos:

  1. alecmuffett/real-world-onion-sites  -- legitimate/research/news/privacy sites
  2. fastfire/deepdarkCTI/ransomware_gang -- ONLINE ransomware leak sites
  3. fastfire/deepdarkCTI/markets         -- ONLINE dark web marketplaces
  4. fastfire/deepdarkCTI/forum           -- ONLINE dark web forums
  5. fastfire/deepdarkCTI/search_engines  -- ONLINE dark web search engines
"""

import concurrent.futures
import datetime
import json
import os
import re
import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.join(BASE_DIR, "config")
CACHE_FILE = os.path.join(CONFIG_DIR, "remote_cache.json")
CACHE_HOURS = 12

ALEC_CAP = 9999
CTI_CAP = 9999

SOURCES = {
    "alecmuffett": "https://raw.githubusercontent.com/alecmuffett/real-world-onion-sites/master/README.md",
    "deepdarkCTI_ransomware": "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/ransomware_gang.md",
    "deepdarkCTI_markets": "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/markets.md",
    "deepdarkCTI_forums": "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/forum.md",
    "deepdarkCTI_search": "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/search_engines.md",
}

ONION_RE = re.compile(r'https?://[a-z2-7]{16,56}\.onion(?:/[^\s\(\)\[\]\"\'\<\>\|]*)?', re.I)
MD_LINK_RE = re.compile(r'\[([^\]]+)\]\(([^\)]+)\)')


def _cache_age_hours():
    if not os.path.exists(CACHE_FILE):
        return 9999
    mtime = datetime.datetime.fromtimestamp(os.path.getmtime(CACHE_FILE))
    return (datetime.datetime.now() - mtime).total_seconds() / 3600


def _fetch(url):
    try:
        r = requests.get(url, timeout=20, headers={"User-Agent": "Mozilla/5.0 (compatible; DarkWebObservatory/2.0)"})
        r.raise_for_status()
        return r.text
    except Exception as e:
        print(f"  [!] Remote fetch failed ({url}): {e}")
        return None


def _clean_title(text):
    """Strip markdown links, stray brackets, and formatting noise."""
    if not text:
        return "Unknown"
    text = re.sub(r'\[([^\]]+)\]\([^\)]*\)', r'\1', text)
    text = re.sub(r'[\[\]`*_]', '', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text[:60] or "Unknown"


def _clean_onion_url(raw_url):
    """Strip redirect wrappers and trailing punctuation from extracted onion URL."""
    url = raw_url.strip()
    for prefix in ("https://href.li/?", "http://href.li/?"):
        if url.startswith(prefix):
            url = url[len(prefix):]
    m = ONION_RE.search(url)
    if not m:
        return None
    clean = m.group(0).rstrip(".,;)|\"'\\")
    return clean


def _infer_alec_category(section_name, url):
    text = f"{section_name} {url}".lower()
    if any(k in text for k in ["news", "times", "bbc", "guardian", "deutsche", "propublica", "intercept", "radio", "press", "journal"]):
        return "news"
    if any(k in text for k in ["duckduckgo", "search", "ahmia", "searx"]):
        return "search"
    if any(k in text for k in ["proton", "mail", "tutanota", "riseup"]):
        return "email"
    if any(k in text for k in ["facebook", "twitter", "mastodon", "reddit", "lemmy", "diaspora"]):
        return "social"
    if any(k in text for k in ["cia", "gov", "police", "archive"]):
        return "government"
    return "privacy"


def _parse_alecmuffett(text):
    """Parse alecmuffett/real-world-onion-sites README, picking one primary URL per site heading."""
    results = []
    seen_urls = set()
    seen_names = set()
    current_section = "Unknown"

    for line in text.splitlines():
        if len(results) >= ALEC_CAP:
            break

        h = re.match(r'^#{1,4}\s+(.+)', line)
        if h:
            current_section = _clean_title(h.group(1))
            continue

        if current_section.lower() in {"contents", "table of contents", "introduction", "contributing", "notes", "about", "unknown"}:
            continue

        urls_in_line = ONION_RE.findall(line)
        if not urls_in_line:
            continue

        for raw_url in urls_in_line:
            url = _clean_onion_url(raw_url)
            if not url:
                continue
            norm = url.rstrip("/").lower()
            if norm in seen_urls:
                continue
            if current_section in seen_names:
                seen_urls.add(norm)
                continue
            seen_urls.add(norm)
            seen_names.add(current_section)
            results.append({
                "name": current_section,
                "url": url,
                "category": _infer_alec_category(current_section, url),
                "deep_scan": False,
                "risk": "low",
                "source": "alecmuffett/real-world-onion-sites",
            })
            break

    return results


def _parse_deepdark_table(text, category="ransomware", risk="high", deep_scan=True, source_tag="fastfire/deepdarkCTI"):
    """
    Parse any fastfire/deepdarkCTI markdown table (ransomware_gang.md, markets.md, forum.md, search_engines.md).
    Includes ONLINE rows and deduplicates by site name & normalized URL.
    """
    results = []
    seen_urls = set()
    seen_names = set()

    for line in text.splitlines():
        if len(results) >= CTI_CAP:
            break
        if ".onion" not in line.lower() or "|" not in line:
            continue
        # Only take ONLINE targets (skip OFFLINE/SEIZED/DEAD entries)
        if not re.search(r'\|\s*ONLINE\s*(?:\||$)', line, re.I):
            continue

        link_match = MD_LINK_RE.search(line)
        if not link_match:
            continue

        raw_name = link_match.group(1)
        raw_url = link_match.group(2)

        name = _clean_title(raw_name)
        if not name or "(list)" in name.lower() or name.lower() in {"link", "mirror", "site"}:
            continue

        url = _clean_onion_url(raw_url)
        if not url:
            continue

        norm = url.rstrip("/").lower()
        if norm in seen_urls or name.lower() in seen_names:
            seen_urls.add(norm)
            continue

        seen_urls.add(norm)
        seen_names.add(name.lower())
        results.append({
            "name": name,
            "url": url,
            "category": category,
            "deep_scan": deep_scan,
            "risk": risk,
            "known_status": "ONLINE",
            "source": source_tag,
        })

    return results


def load_cached_targets():
    """Fast read of previously cached remote targets without network I/O."""
    if not os.path.exists(CACHE_FILE):
        return []
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception:
        return []


def fetch_and_merge(force=False):
    if not force and _cache_age_hours() < CACHE_HOURS:
        cached = load_cached_targets()
        if cached:
            print(f"  [*] Remote cache fresh ({len(cached)} targets) -- skipping fetch.")
            return cached

    specs = [
        ("alecmuffett", SOURCES["alecmuffett"], lambda txt: _parse_alecmuffett(txt)),
        ("deepdarkCTI_ransomware", SOURCES["deepdarkCTI_ransomware"], lambda txt: _parse_deepdark_table(txt, "ransomware", "high", True, "fastfire/deepdarkCTI (ransomware)")),
        ("deepdarkCTI_markets", SOURCES["deepdarkCTI_markets"], lambda txt: _parse_deepdark_table(txt, "marketplace", "high", True, "fastfire/deepdarkCTI (markets)")),
        ("deepdarkCTI_forums", SOURCES["deepdarkCTI_forums"], lambda txt: _parse_deepdark_table(txt, "forums", "high", True, "fastfire/deepdarkCTI (forums)")),
        ("deepdarkCTI_search", SOURCES["deepdarkCTI_search"], lambda txt: _parse_deepdark_table(txt, "search", "low", False, "fastfire/deepdarkCTI (search)")),
    ]

    remote = []
    seen_norms = set()

    print("  [*] Fetching real-world CTI & onion lists in parallel...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        future_map = {ex.submit(_fetch, url): (key, parser) for key, url, parser in specs}
        for fut in concurrent.futures.as_completed(future_map):
            key, parser = future_map[fut]
            try:
                text = fut.result()
                if text:
                    parsed = parser(text)
                    added = 0
                    for item in parsed:
                        norm = item["url"].rstrip("/").lower()
                        if norm not in seen_norms:
                            seen_norms.add(norm)
                            remote.append(item)
                            added += 1
                    print(f"      -> {key}: {added} unique real-world targets")
            except Exception as e:
                print(f"      [!] {key} parse failed: {e}")

    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(remote, f, indent=2)
    print(f"  [+] Remote fetch done: {len(remote)} total targets cached.")
    return remote


def merge_with_local(local_targets, remote_targets):
    local_urls = {t["url"].rstrip("/").lower() for t in local_targets}
    local_names = {t.get("name", "").strip().lower() for t in local_targets}
    merged = [dict(t, origin="local") for t in local_targets]
    added = 0
    for t in remote_targets:
        norm_url = t["url"].rstrip("/").lower()
        norm_name = t.get("name", "").strip().lower()
        if norm_url not in local_urls and norm_name not in local_names:
            item = dict(t, origin="remote")
            merged.append(item)
            local_urls.add(norm_url)
            local_names.add(norm_name)
            added += 1
    print(f"  [+] {len(local_targets)} local + {added} remote = {len(merged)} total")
    return merged
