#!/usr/bin/env python3
"""
On-Demand Deep Scan API
Performs comprehensive multi-page reconnaissance over Tor and extracts
validated IOCs, crypto wallets, PGP keys, messaging handles, attack surface,
and server/security telemetry.
"""

import concurrent.futures
import datetime
import json
import os
import re
import sys
import time
import urllib3
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from advanced_ioc_extractor import (
    extract_all_advanced_iocs,
    extract_emails,
    extract_crypto_addresses,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PROXIES = {
    'http': 'socks5h://127.0.0.1:9050',
    'https': 'socks5h://127.0.0.1:9050'
}

HEADERS = {
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; rv:115.0) Gecko/20100101 Firefox/115.0'
}

PGP_BLOCK_PATTERN = re.compile(
    r'-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----',
    re.DOTALL,
)
PGP_FINGERPRINT_PATTERN = re.compile(r'\b[A-F0-9]{16,40}\b')
ONION_PATTERN = re.compile(r'[a-z2-7]{16,56}\.onion', re.I)

_SKIP_EXTS = (
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp', '.ico', '.css', '.js',
    '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar', '.gz', '.mp4',
    '.mp3', '.webm', '.avi', '.mov', '.xml', '.json',
)
_PRIORITY_KEYWORDS = (
    'contact', 'about', 'pgp', 'key', 'mirror', 'faq', 'donate', 'support',
    'vendor', 'rule', 'market', 'shop', 'news', 'blog', 'forum', 'login',
    'register', 'team', 'staff', 'imprint', 'legal', 'privacy', 'security',
)


def extract_pgp_keys(content, limit=25):
    blocks = PGP_BLOCK_PATTERN.findall(content)[:limit]
    keys = []
    for block in blocks:
        m = PGP_FINGERPRINT_PATTERN.search(block)
        comment_m = re.search(r'Comment:\s*(.+)', block)
        fp = m.group(0) if m else "PGP Public Key Block"
        if comment_m:
            fp = f"{fp} ({comment_m.group(1).strip()[:50]})"
        keys.append(fp)
    return keys


def extract_onion_links(html_content, base_url, limit=100):
    onions = sorted({o.lower() for o in ONION_PATTERN.findall(html_content)})
    base = urlparse(base_url).netloc.lower()
    return [o for o in onions if o != base][:limit]


def extract_page_title(html_content, soup=None):
    """Extract clean page title using BeautifulSoup with og:title and h1 fallbacks."""
    try:
        if soup is None:
            soup = BeautifulSoup(html_content, 'html.parser')
        if soup.title:
            title_txt = soup.title.get_text(" ", strip=True)
            if title_txt:
                return title_txt[:120]
        og = soup.find('meta', property='og:title') or soup.find('meta', attrs={'name': 'title'})
        if og and og.get('content'):
            return og['content'].strip()[:120]
        h1 = soup.find('h1')
        if h1:
            h1_txt = h1.get_text(" ", strip=True)
            if h1_txt:
                return h1_txt[:120]
    except Exception:
        pass
    return "No Title Metadata"


def extract_meta_info(soup):
    meta = {
        'description': '',
        'generator': '',
        'keywords': '',
        'language': '',
    }
    try:
        html_tag = soup.find('html')
        if html_tag and html_tag.get('lang'):
            meta['language'] = str(html_tag.get('lang'))[:20]
        for tag_name in ('description', 'generator', 'keywords'):
            m = soup.find('meta', attrs={'name': re.compile(f'^{tag_name}$', re.I)})
            if m and m.get('content'):
                meta[tag_name] = m['content'].strip()[:250]
    except Exception:
        pass
    return meta


def analyze_server_headers(headers):
    analysis = {
        'server': headers.get('Server', 'Unknown'),
        'x_powered_by': headers.get('X-Powered-By', 'None'),
        'backend': headers.get('X-Backend-Server', headers.get('Via', 'None')),
        'real_ip_leaked': headers.get('X-Real-IP', headers.get('X-Forwarded-For', 'No')),
        'content_type': headers.get('Content-Type', 'Unknown'),
        'php_version': None,
        'apache_version': None,
        'nginx_version': None,
    }
    if 'Apache' in analysis['server']:
        m = re.search(r'Apache/([\d.]+)', analysis['server'])
        if m:
            analysis['apache_version'] = m.group(1)
    if 'nginx' in analysis['server']:
        m = re.search(r'nginx/([\d.]+)', analysis['server'])
        if m:
            analysis['nginx_version'] = m.group(1)
    if 'PHP' in analysis['x_powered_by']:
        m = re.search(r'PHP/([\d.]+)', analysis['x_powered_by'])
        if m:
            analysis['php_version'] = m.group(1)
    return analysis


def check_security_headers(headers):
    return {
        'csp': headers.get('Content-Security-Policy', 'Missing'),
        'x_frame_options': headers.get('X-Frame-Options', 'Missing'),
        'xss_protection': headers.get('X-XSS-Protection', 'Missing'),
        'x_content_type_options': headers.get('X-Content-Type-Options', 'Missing'),
        'hsts': headers.get('Strict-Transport-Security', 'Missing'),
        'referrer_policy': headers.get('Referrer-Policy', 'Missing'),
    }


def detect_technologies(html, headers, soup=None):
    techs = set()
    html_l = html.lower()
    if 'wp-content' in html_l or 'wordpress' in html_l:
        techs.add('WordPress')
    if 'drupal' in html_l:
        techs.add('Drupal')
    if 'joomla' in html_l:
        techs.add('Joomla')
    if 'csrfmiddlewaretoken' in html_l or 'django' in html_l:
        techs.add('Django')
    if 'laravel' in html_l or 'xsrf-token' in html_l:
        techs.add('Laravel')
    if 'react' in html_l or '__next_data__' in html_l or 'data-reactroot' in html_l:
        techs.add('React / Next.js')
    if 'vue' in html_l or 'data-v-' in html_l:
        techs.add('Vue.js')
    if 'angular' in html_l or 'ng-version' in html_l:
        techs.add('Angular')
    if 'bootstrap' in html_l:
        techs.add('Bootstrap')
    if 'tailwind' in html_l:
        techs.add('Tailwind CSS')
    if 'jquery' in html_l:
        techs.add('jQuery')
    if 'phpbb' in html_l:
        techs.add('phpBB')
    if 'cloudflare' in html_l or 'cf-ray' in str(headers).lower():
        techs.add('Cloudflare')
    if 'onion-location' in str(headers).lower():
        techs.add('Onion-Location Header')
    srv = headers.get('Server', '')
    if 'nginx' in srv.lower():
        techs.add('nginx')
    if 'apache' in srv.lower():
        techs.add('Apache')
    if 'PHP' in headers.get('X-Powered-By', ''):
        techs.add('PHP')
    if 'ASP.NET' in headers.get('X-Powered-By', ''):
        techs.add('ASP.NET')
    if soup:
        gen = soup.find('meta', attrs={'name': re.compile(r'^generator$', re.I)})
        if gen and gen.get('content'):
            techs.add(gen['content'].strip()[:40])
    return sorted(techs)


def extract_forms(soup, limit=25):
    forms = []
    for form in soup.find_all('form')[:limit]:
        data = {
            'action': form.get('action', '/'),
            'method': form.get('method', 'GET').upper(),
            'inputs': []
        }
        for inp in form.find_all(['input', 'textarea', 'select'])[:20]:
            data['inputs'].append({
                'name': inp.get('name') or inp.get('id') or 'unnamed',
                'type': inp.get('type', inp.name)
            })
        forms.append(data)
    return forms


def extract_scripts_and_links(soup, base_url):
    """Discover external JS scripts and internal crawl candidates."""
    base_netloc = urlparse(base_url).netloc.lower()
    external_scripts = set()
    internal_candidates = []
    seen_urls = {base_url.rstrip("/")}

    for s in soup.find_all('script', src=True):
        src = s.get('src', '').strip()
        if src:
            abs_src = urljoin(base_url, src)
            if urlparse(abs_src).netloc.lower() != base_netloc:
                external_scripts.add(abs_src)

    for a in soup.find_all('a', href=True):
        href = a.get('href', '').strip()
        if not href or href.startswith(('#', 'javascript:', 'mailto:', 'tel:')):
            continue
        abs_url = urljoin(base_url, href).split('#')[0]
        parsed = urlparse(abs_url)
        if parsed.scheme not in ('http', 'https'):
            continue
        if parsed.netloc.lower() != base_netloc:
            continue
        if parsed.path.lower().endswith(_SKIP_EXTS):
            continue
        norm = abs_url.rstrip("/")
        if norm in seen_urls:
            continue
        seen_urls.add(norm)
        score = sum(1 for kw in _PRIORITY_KEYWORDS if kw in abs_url.lower() or kw in (a.get_text() or '').lower())
        internal_candidates.append((score, abs_url))

    internal_candidates.sort(key=lambda x: x[0], reverse=True)
    return sorted(external_scripts)[:50], [u for _, u in internal_candidates]


def _fetch_subpage(session, sub_url, proxies):
    try:
        r = session.get(sub_url, proxies=proxies, timeout=8, verify=False, allow_redirects=True)
        if r.status_code < 400 and 'text/html' in r.headers.get('Content-Type', 'text/html').lower():
            sub_soup = BeautifulSoup(r.text, 'html.parser')
            return {
                'url': sub_url,
                'http_code': r.status_code,
                'title': extract_page_title(r.text, sub_soup),
                'content_length': len(r.content),
                'html': r.text,
                'soup': sub_soup,
            }
    except Exception:
        pass
    return None


def perform_deep_scan(url, max_crawl_pages=5):
    """
    Perform a comprehensive multi-page deep scan on any onion or clearnet URL.
    Includes protocol auto-fallback (http <-> https), Tor circuit retries,
    multi-page internal link crawling, and full IOC harvesting.
    """
    t_start = time.time()
    url = url.strip().strip('"').strip("'")
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "http://" + url

    is_onion = ".onion" in url.lower()
    active_proxies = PROXIES if is_onion else None

    urls_to_try = [url]
    if url.startswith("http://"):
        urls_to_try.append(url.replace("http://", "https://", 1))
    elif url.startswith("https://"):
        urls_to_try.append(url.replace("https://", "http://", 1))

    last_error = "Connection failed - hidden service is offline or unreachable"
    session = requests.Session()
    session.headers.update(HEADERS)

    for attempt_url in urls_to_try:
        for retry in range(2):
            try:
                print(f"[*] Probing: {attempt_url} (attempt={retry+1}, is_onion={is_onion})", file=sys.stderr)
                resp = session.get(attempt_url, proxies=active_proxies, timeout=14, verify=False, allow_redirects=True)

                soup = BeautifulSoup(resp.text, 'html.parser')
                title = extract_page_title(resp.text, soup)
                meta_info = extract_meta_info(soup)
                ext_scripts, crawl_targets = extract_scripts_and_links(soup, attempt_url)

                crawled_pages = [{
                    'url': attempt_url,
                    'http_code': resp.status_code,
                    'title': title,
                    'content_length': len(resp.content),
                }]

                combined_html_parts = [resp.text]
                all_forms = extract_forms(soup)
                all_techs = set(detect_technologies(resp.text, resp.headers, soup))

                # Crawl up to max_crawl_pages high-value internal pages in parallel
                sub_urls = crawl_targets[:max_crawl_pages]
                if sub_urls:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(sub_urls))) as ex:
                        futs = [ex.submit(_fetch_subpage, session, su, active_proxies) for su in sub_urls]
                        for fut in concurrent.futures.as_completed(futs):
                            sub = fut.result()
                            if sub:
                                combined_html_parts.append(sub['html'])
                                crawled_pages.append({
                                    'url': sub['url'],
                                    'http_code': sub['http_code'],
                                    'title': sub['title'],
                                    'content_length': sub['content_length'],
                                })
                                all_forms.extend(extract_forms(sub['soup']))
                                all_techs.update(detect_technologies(sub['html'], resp.headers, sub['soup']))

                combined_html = "\n".join(combined_html_parts)
                adv_iocs = extract_all_advanced_iocs(combined_html)
                crypto = adv_iocs.get('crypto_addresses', {})
                linked_onions = extract_onion_links(combined_html, attempt_url)
                pgp_keys = extract_pgp_keys(combined_html)

                # Deduplicate forms by action+method
                uniq_forms = []
                seen_form_keys = set()
                for fm in all_forms:
                    fk = (fm['method'], fm['action'])
                    if fk not in seen_form_keys:
                        seen_form_keys.add(fk)
                        uniq_forms.append(fm)

                cookies_list = [
                    {
                        'name': c.name,
                        'secure': c.secure,
                        'httponly': bool(c.has_nonstandard_attr('HttpOnly')),
                        'domain': c.domain,
                    }
                    for c in resp.cookies
                ]

                elapsed = round(time.time() - t_start, 2)
                result = {
                    'success': True,
                    'timestamp': datetime.datetime.now().isoformat(),
                    'elapsed_seconds': elapsed,
                    'url': attempt_url,
                    'http_code': resp.status_code,
                    'title': title,
                    'meta_info': meta_info,
                    'pages_scanned': len(crawled_pages),
                    'crawled_pages': crawled_pages,
                    'emails': adv_iocs.get('emails', []),
                    'bitcoin_addresses': crypto.get('bitcoin', []),
                    'crypto_addresses': crypto,
                    'pgp_keys': pgp_keys,
                    'linked_onions': linked_onions,
                    'ipv4_addresses': adv_iocs.get('ipv4_addresses', []),
                    'ipv6_addresses': adv_iocs.get('ipv6_addresses', []),
                    'clearnet_domains': adv_iocs.get('clearnet_domains', []),
                    'external_urls': adv_iocs.get('urls', []),
                    'external_scripts': ext_scripts,
                    'telegram_handles': adv_iocs.get('telegram_handles', []),
                    'messaging_ids': adv_iocs.get('messaging_ids', {}),
                    'file_hashes': adv_iocs.get('file_hashes', {}),
                    'cve_ids': adv_iocs.get('cve_ids', []),
                    'phone_numbers': adv_iocs.get('phone_numbers', []),
                    'cookies': cookies_list,
                    'server_analysis': analyze_server_headers(resp.headers),
                    'security_headers': check_security_headers(resp.headers),
                    'technologies': sorted(all_techs),
                    'forms': uniq_forms[:25],
                    'content_length': sum(p['content_length'] for p in crawled_pages),
                    'ssl_info': {
                        'enabled': attempt_url.startswith('https'),
                        'version': getattr(resp.raw, 'version', 'Unknown')
                    }
                }
                print(
                    f"[+] Deep scan complete for {attempt_url} (HTTP {resp.status_code}, {len(crawled_pages)} pages, {elapsed}s)",
                    file=sys.stderr,
                )
                return result

            except requests.exceptions.SSLError:
                last_error = f"SSL/TLS Handshake failed on {attempt_url}"
                break
            except requests.exceptions.Timeout:
                last_error = "Request timeout (>14s) - target server is unresponsive"
            except requests.exceptions.ConnectionError as ce:
                err_str = str(ce)
                if "111" in err_str or "refused" in err_str:
                    last_error = f"Connection refused on {attempt_url} (web server not accepting connections)"
                    break
                else:
                    last_error = "Target onion is offline, unreachable, or no HSDir descriptors exist"
            except Exception as e:
                last_error = f"Scan error: {str(e)}"

    return {
        'success': False,
        'error': last_error,
        'url': url,
        'is_offline_host': True
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({
            'success': False,
            'error': 'No URL provided. Usage: python3 on_demand_scan.py <onion_url>'
        }))
        sys.exit(1)

    target_url = sys.argv[1].strip()
    print(json.dumps(perform_deep_scan(target_url), indent=2))
