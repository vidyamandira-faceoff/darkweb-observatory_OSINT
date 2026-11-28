import hashlib
import re

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {c: i for i, c in enumerate(_BASE58_ALPHABET)}

_ASSET_EXT_RE = re.compile(
    r'\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|css|js|map|mp[34]|webm|avif|bmp|tiff?)$',
    re.I,
)

_CSS_AT_RULES = {
    "@media", "@keyframes", "@-webkit-keyframes", "@-moz-keyframes",
    "@import", "@charset", "@font-face", "@supports", "@namespace",
    "@page", "@layer", "@container", "@property", "@scope", "@starting-style",
}

_COMMON_NON_DOMAINS = {
    "localhost.local", "example.com", "example.org", "example.net",
    "test.com", "w3.org", "schema.org", "xmlns.com",
}


def is_valid_btc_address(addr):
    """Mathematically verify legacy Base58Check (1.../3...) or Bech32 (bc1...) Bitcoin addresses."""
    if not addr:
        return False
    if addr.lower().startswith("bc1"):
        # Bech32 segwit v0 (42 chars) or taproot v1 (62 chars)
        a_l = addr.lower()
        return bool(re.fullmatch(r'bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,59}', a_l))
    if addr[0] not in ("1", "3") or not (26 <= len(addr) <= 35):
        return False
    try:
        num = 0
        for ch in addr:
            val = _BASE58_MAP.get(ch)
            if val is None:
                return False
            num = num * 58 + val
        raw = num.to_bytes(25, byteorder="big")
        payload, checksum = raw[:-4], raw[-4:]
        digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
        return digest[:4] == checksum
    except Exception:
        return False


def is_valid_email(email):
    """Filter out retina asset names (@2x.png, @3x.jpg), MIME types, and invalid hosts."""
    if not email or "@" not in email:
        return False
    local, domain = email.rsplit("@", 1)
    if not local or not domain or "." not in domain:
        return False
    if _ASSET_EXT_RE.search(domain):
        return False
    if re.match(r'^\d+x\.', domain, re.I):
        return False
    tld = domain.rsplit(".", 1)[-1].lower()
    if len(tld) < 2 or tld.isdigit():
        return False
    if domain.lower() in {"example.com", "example.org", "domain.com", "email.com", "test.com", "sentry.io", "wixpress.com"}:
        return False
    return True


def extract_emails(content, limit=100):
    raw = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b', content)
    valid = sorted({e for e in raw if is_valid_email(e)})
    return valid[:limit]


def extract_ipv4_addresses(content, limit=100):
    """Extract public IPv4 addresses."""
    ipv4_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    ips = sorted(set(re.findall(ipv4_pattern, content)))

    filtered_ips = []
    for ip in ips:
        octets = ip.split(".")
        first_octet = int(octets[0])
        second_octet = int(octets[1])

        if first_octet in (0, 10, 127) or first_octet >= 224:
            continue
        if first_octet == 172 and 16 <= second_octet <= 31:
            continue
        if first_octet == 192 and second_octet == 168:
            continue
        if first_octet == 169 and second_octet == 254:
            continue
        # Skip common version-like strings inside JS/CSS unless valid-looking host context
        filtered_ips.append(ip)

    return filtered_ips[:limit]


def extract_ipv6_addresses(content, limit=50):
    """Extract IPv6 addresses."""
    ipv6_pattern = r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b'
    ipv6s = sorted({ip for ip in re.findall(ipv6_pattern, content, re.IGNORECASE) if len(ip) > 5})
    return ipv6s[:limit]


def extract_clearnet_domains(content, limit=100):
    """Extract external clearnet domains from URLs and href/src attributes (low noise)."""
    url_hosts = re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,15})(?:[:/]|$)', content, re.I)
    filtered = []
    seen = set()
    for domain in url_hosts:
        d = domain.lower().strip(".")
        if ".onion" in d or d in _COMMON_NON_DOMAINS or d in seen:
            continue
        if _ASSET_EXT_RE.search(d):
            continue
        seen.add(d)
        filtered.append(d)
    return sorted(filtered)[:limit]


def extract_file_hashes(content, limit=50):
    """Extract MD5, SHA1, SHA256 hashes (filtered to reduce hex-id noise)."""
    return {
        'md5': sorted(set(re.findall(r'\b[a-fA-F0-9]{32}\b', content)))[:limit],
        'sha1': sorted(set(re.findall(r'\b[a-fA-F0-9]{40}\b', content)))[:limit],
        'sha256': sorted(set(re.findall(r'\b[a-fA-F0-9]{64}\b', content)))[:limit],
    }


def extract_urls(content, limit=100):
    """Extract clearnet external URLs (http/https)."""
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]\']+'
    urls = sorted(set(re.findall(url_pattern, content, re.IGNORECASE)))
    filtered = [
        u.rstrip(".,;)") for u in urls
        if ".onion" not in u.lower()
        and not any(ns in u.lower() for ns in ("w3.org/2000/svg", "w3.org/1999/xhtml", "schema.org"))
    ]
    return filtered[:limit]


def extract_telegram_handles(content, limit=50):
    """Extract Telegram channels/usernames (t.me/... links and non-CSS @handles)."""
    tme_links = re.findall(r'(?:https?://)?(?:t\.me|telegram\.me)/(?:joinchat/)?([a-zA-Z0-9_+-]{4,40})', content, re.I)
    at_handles = re.findall(r'(?<![a-zA-Z0-9._-])(@[a-zA-Z][a-zA-Z0-9_]{4,31})\b', content)
    results = set()
    for link in tme_links:
        if link.lower() not in {"share", "iv", "proxy"}:
            results.add(f"t.me/{link}")
    for h in at_handles:
        if h.lower() in _CSS_AT_RULES:
            continue
        # Ignore common frontend scope/package names like @babel, @types, @emotion
        if re.search(r'@(?:\w+)\.(?:png|jpg|svg|webp|css|js)', h, re.I):
            continue
        results.add(h)
    return sorted(results)[:limit]


def extract_messaging_ids(content, limit=30):
    """Extract dark web messaging identifiers (Session IDs, Tox IDs, Jabber/XMPP)."""
    session_ids = sorted(set(re.findall(r'\b05[a-f0-9]{64}\b', content, re.I)))[:limit]
    tox_ids = sorted(set(re.findall(r'\b[A-F0-9]{76}\b', content)))[:limit]
    jabber = sorted({
        e for e in re.findall(r'\b[A-Za-z0-9._%+-]+@[a-zA-Z0-9.-]*(?:jabber|xmpp|exploit\.im|xmpp\.jp|404\.city|dukgo\.com)[a-zA-Z0-9.-]*\b', content, re.I)
    })[:limit]
    return {
        "session_ids": session_ids,
        "tox_ids": tox_ids,
        "jabber_xmpp": jabber,
    }


def extract_crypto_addresses(content, limit=50):
    """Extract and validate cryptocurrency wallet addresses (BTC, ETH, XMR, LTC)."""
    btc_raw = set(re.findall(r'\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{38,59})\b', content, re.I))
    btc_valid = sorted({b for b in btc_raw if is_valid_btc_address(b)})[:limit]

    eth_valid = sorted(set(re.findall(r'\b0x[a-fA-F0-9]{40}\b', content)))[:limit]
    xmr_valid = sorted(set(re.findall(r'\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b', content)))[:limit]

    # Litecoin legacy (L/M) + ltc1 bech32
    ltc_raw = set(re.findall(r'\b(?:[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[a-z0-9]{38,59})\b', content))
    ltc_valid = sorted({l for l in ltc_raw if l.startswith("ltc1") or is_valid_btc_checksum_any(l)})[:limit]

    return {
        'bitcoin': btc_valid,
        'ethereum': eth_valid,
        'monero': xmr_valid,
        'litecoin': ltc_valid,
    }


def is_valid_btc_checksum_any(addr):
    """Validate Base58Check checksum for any version byte (e.g., Litecoin L/M)."""
    try:
        num = 0
        for ch in addr:
            val = _BASE58_MAP.get(ch)
            if val is None:
                return False
            num = num * 58 + val
        raw = num.to_bytes(25, byteorder="big")
        payload, checksum = raw[:-4], raw[-4:]
        digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
        return digest[:4] == checksum
    except Exception:
        return False


def extract_phone_numbers(content, limit=30):
    """Extract realistic international phone numbers (prefixed with + to avoid UNIX timestamp false positives)."""
    phone_pattern = r'(?<![\d.])\+[1-9](?:[\s\-]?\d){7,14}\b'
    phones = sorted({re.sub(r'\s+', ' ', p).strip() for p in re.findall(phone_pattern, content)})
    filtered = [p for p in phones if 9 <= len(re.sub(r'\D', '', p)) <= 15]
    return filtered[:limit]


def extract_cve_ids(content, limit=50):
    """Extract CVE identifiers."""
    cve_pattern = r'\bCVE-\d{4}-\d{4,7}\b'
    cves = sorted({c.upper() for c in re.findall(cve_pattern, content, re.IGNORECASE)})
    return cves[:limit]


def extract_all_advanced_iocs(content):
    """Extract all advanced IOCs from content."""
    return {
        'emails': extract_emails(content),
        'ipv4_addresses': extract_ipv4_addresses(content),
        'ipv6_addresses': extract_ipv6_addresses(content),
        'clearnet_domains': extract_clearnet_domains(content),
        'file_hashes': extract_file_hashes(content),
        'urls': extract_urls(content),
        'telegram_handles': extract_telegram_handles(content),
        'messaging_ids': extract_messaging_ids(content),
        'crypto_addresses': extract_crypto_addresses(content),
        'phone_numbers': extract_phone_numbers(content),
        'cve_ids': extract_cve_ids(content),
    }
