import concurrent.futures
import html
import json
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import requests

try:
    import feedparser
    HAS_FEEDPARSER = True
except ImportError:
    HAS_FEEDPARSER = False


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
NEWS_DATABASE = os.path.join(WEB_DIR, "news_feed.json")

# Expanded verified live cybersecurity & ransomware RSS/Atom feeds
NEWS_FEEDS = {
    'bleeping_computer': 'https://www.bleepingcomputer.com/feed/',
    'krebs_on_security': 'https://krebsonsecurity.com/feed/',
    'the_hacker_news': 'https://feeds.feedburner.com/TheHackersNews',
    'dark_reading': 'https://www.darkreading.com/rss.xml',
    'the_record': 'https://therecord.media/feed',
    'cyberscoop': 'https://cyberscoop.com/feed/',
    'cisa_advisories': 'https://www.cisa.gov/cybersecurity-advisories/all.xml',
    'sans_isc': 'https://isc.sans.edu/rssfeed_full.xml',
    'unit42_threat_intel': 'https://unit42.paloaltonetworks.com/feed/',
    'malwarebytes_labs': 'https://www.malwarebytes.com/blog/feed/index.xml',
    'graham_cluley': 'https://grahamcluley.com/feed/',
    'ars_technica_security': 'https://feeds.arstechnica.com/arstechnica/technology-lab',
    'ransomware_live': 'https://www.ransomware.live/rss.xml',
}

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0',
    'Accept': 'application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8',
}


def clean_tag(tag):
    if '}' in tag:
        return tag.split('}', 1)[1]
    return tag


def get_text_safe(element, tag_name):
    if element.find(tag_name) is not None:
        return element.find(tag_name).text
    for child in element:
        if clean_tag(child.tag) == tag_name:
            return child.text
    return None


def get_attrib_safe(element, tag_name, attrib):
    for child in element:
        if clean_tag(child.tag) == tag_name:
            return child.get(attrib)
    return None


def parse_timestamp(date_str):
    """Parse RFC-2822, ISO-8601, or YYYY-MM-DD timestamps reliably for chronological sorting."""
    if not date_str:
        return 0.0
    s = date_str.strip()
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        pass
    try:
        iso_s = s.replace('Z', '+00:00')
        dt = datetime.fromisoformat(iso_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        pass
    return 0.0


def determine_category(title, description, source_key=""):
    """Auto-categorize article based on keywords and source."""
    if source_key == "ransomware_live":
        return "Ransomware"
    if source_key == "cisa_advisories":
        return "Vulnerabilities"

    text = f"{title} {description}".lower()
    if any(x in text for x in ['ransomware', 'encrypt', 'extortion', 'lockbit', 'clop', 'blackcat', 'akira', 'qilin', 'victim', 'ransom']):
        return 'Ransomware'
    if any(x in text for x in ['breach', 'leak', 'stolen', 'database', 'exposed', 'exfiltrated', 'dumped', 'compromised']):
        return 'Data Breaches'
    if any(x in text for x in ['cve-', 'vulnerability', 'patch', 'zero-day', '0-day', 'exploit', 'flaw', 'advisory', 'rce']):
        return 'Vulnerabilities'
    if any(x in text for x in ['apt', 'malware', 'spyware', 'trojan', 'campaign', 'actor', 'phishing', 'backdoor', 'botnet', 'stealer', 'c2']):
        return 'Threat Intel'
    if any(x in text for x in ['fbi', 'arrest', 'sentenced', 'court', 'charge', 'police', 'seized', 'guilty', 'europol', 'indictment']):
        return 'Law Enforcement'
    if any(x in text for x in ['bank', 'crypto', 'bitcoin', 'scam', 'fraud', 'laundering', 'wallet', 'heist']):
        return 'Financial Crime'

    return 'General News'


def _clean_html_text(raw, max_len=280):
    if not raw:
        return ''
    txt = html.unescape(re.sub(r'<[^>]+>', ' ', str(raw)))
    txt = re.sub(r'\s+', ' ', txt).strip()
    if len(txt) > max_len:
        return txt[:max_len].rstrip() + '...'
    return txt


def fetch_rss_feed(feed_name, feed_url):
    """Fetch and parse up to 30 real articles from one RSS/Atom feed."""
    try:
        resp = requests.get(feed_url, timeout=14, headers=HEADERS)
        if resp.status_code >= 400:
            print(f"    [!] {feed_name}: HTTP {resp.status_code}")
            return []

        articles = []
        source_display = feed_name.replace('_', ' ').title()

        # Prefer feedparser if installed (handles Atom/RSS quirks cleanly)
        if HAS_FEEDPARSER:
            parsed = feedparser.parse(resp.content)
            for entry in parsed.entries[:30]:
                title = html.unescape(entry.get('title', 'No Title')).strip()
                link = entry.get('link', '#')
                raw_desc = entry.get('summary', '') or entry.get('description', '')
                clean_desc = _clean_html_text(raw_desc)
                pub_str = entry.get('published') or entry.get('updated') or ''
                sort_key = parse_timestamp(pub_str)
                if sort_key == 0.0 and entry.get('published_parsed'):
                    try:
                        sort_key = datetime(*entry.published_parsed[:6], tzinfo=timezone.utc).timestamp()
                    except Exception:
                        pass
                articles.append({
                    'title': title,
                    'link': link,
                    'description': clean_desc,
                    'published': pub_str[:32],
                    'source': source_display,
                    'category': determine_category(title, clean_desc, feed_name),
                    'sort_key': sort_key,
                })
            print(f"    [+] {feed_name}: {len(articles)} articles")
            return articles

        # Fallback stdlib XML ElementTree parser
        root = ET.fromstring(resp.content)
        items = [elem for elem in root.iter() if clean_tag(elem.tag) in ('item', 'entry')]
        for item in items[:30]:
            try:
                title = html.unescape(get_text_safe(item, 'title') or 'No Title').strip()
                link = get_text_safe(item, 'link') or get_attrib_safe(item, 'link', 'href') or '#'
                raw_desc = get_text_safe(item, 'description') or get_text_safe(item, 'summary') or ''
                clean_desc = _clean_html_text(raw_desc)
                pub_str = get_text_safe(item, 'pubDate') or get_text_safe(item, 'published') or get_text_safe(item, 'updated') or ''
                sort_key = parse_timestamp(pub_str)

                articles.append({
                    'title': title,
                    'link': link,
                    'description': clean_desc,
                    'published': pub_str[:32],
                    'source': source_display,
                    'category': determine_category(title, clean_desc, feed_name),
                    'sort_key': sort_key,
                })
            except Exception:
                continue

        print(f"    [+] {feed_name}: {len(articles)} articles")
        return articles
    except Exception as e:
        print(f"    [!] Failed {feed_name}: {e}")
        return []


def aggregate_news_feed():
    print("[*] Aggregating cybersecurity news feeds in parallel...")
    all_news = []
    seen_links = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(fetch_rss_feed, name, url): name for name, url in NEWS_FEEDS.items()}
        for fut in concurrent.futures.as_completed(futs):
            for art in fut.result():
                link_norm = (art.get('link') or '').strip()
                if link_norm and link_norm in seen_links:
                    continue
                if link_norm:
                    seen_links.add(link_norm)
                all_news.append(art)

    all_news.sort(key=lambda x: x.get('sort_key', 0), reverse=True)
    final_list = all_news[:250]

    sources_summary = {}
    for a in final_list:
        s = a.get('source', 'Unknown')
        sources_summary[s] = sources_summary.get(s, 0) + 1

    data = {
        'last_updated': datetime.now().isoformat(),
        'total_articles': len(final_list),
        'sources_summary': sources_summary,
        'articles': final_list
    }

    try:
        with open(NEWS_DATABASE, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2)
        print(f"[+] Saved {len(final_list)} real news articles across {len(sources_summary)} sources to {NEWS_DATABASE}")
    except Exception as e:
        print(f"[!] Failed to save database: {e}")


if __name__ == "__main__":
    aggregate_news_feed()
