#!/usr/bin/python3
import sys
import os
import json
import datetime
import re
from datetime import datetime as dt

try:
    import cgitb
    cgitb.enable(format="text")
except ImportError:
    pass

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
OUTPUT_FILE = os.path.join(WEB_DIR, "news_feed.json")
NEWS_SOURCES = [
    {'name': 'The Hacker News', 'url': 'https://feeds.feedburner.com/TheHackersNews', 'category': 'General'},
    {'name': 'Krebs on Security', 'url': 'https://krebsonsecurity.com/feed/', 'category': 'Investigation'},
    {'name': 'Bleeping Computer', 'url': 'https://www.bleepingcomputer.com/feed/', 'category': 'General'},
    {'name': 'Dark Reading', 'url': 'https://www.darkreading.com/rss_simple.asp', 'category': 'Enterprise'},
    {'name': 'Threatpost', 'url': 'https://threatpost.com/feed/', 'category': 'Threat Intel'}
]

def clean_html(text):
    if not text: return ""
    text = re.sub(r'<[^>]+>', '', text)
    return re.sub(r'\s+', ' ', text).strip()

def fetch_news():
    """Fetch cybersecurity news from configured RSS feeds"""
    try:
        import feedparser
    except ImportError:
        print("[!] feedparser not installed", file=sys.stderr)
        return False

    all_articles = []
    for source in NEWS_SOURCES:
        try:
            feed = feedparser.parse(source['url'])
            for entry in feed.entries[:5]:
                published = entry.get('published', entry.get('updated', datetime.datetime.now().isoformat()))
                article = {
                    'title': clean_html(entry.get('title', 'No Title')),
                    'link': entry.get('link', '#'),
                    'description': clean_html(entry.get('summary', entry.get('description', '')))[:300],
                    'published': published,
                    'source': source['name'],
                    'category': source['category']
                }
                all_articles.append(article)
        except Exception as e:
            continue

    output = {
        'last_updated': datetime.datetime.now().isoformat(),
        'generated': datetime.datetime.now().isoformat(),
        'total_articles': len(all_articles),
        'articles': all_articles
    }
    
    try:
        with open(OUTPUT_FILE, 'w') as f:
            json.dump(output, f, indent=2)
        return True
    except Exception as e:
        print(f"[!] Error saving news feed: {e}", file=sys.stderr)
        return False

if __name__ == "__main__":
    print("Content-Type: application/json\n")
    success = fetch_news()
    print(json.dumps({"success": success, "message": "News feed updated" if success else "Failed to update"}))
