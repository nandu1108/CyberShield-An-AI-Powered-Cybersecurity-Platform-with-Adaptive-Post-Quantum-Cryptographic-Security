"""URL features, shared by training and the server."""
import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit

WORDS = ("login", "verify", "secure", "account", "update", "signin", "bank", "confirm", "password")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly"}
NAMES = ["url_len", "host_len", "path_len", "dots", "hyphens", "digits", "at_sign", "subdomains",
         "is_ip", "https", "words", "entropy", "punycode", "shortener", "query_len"]


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def extract(url: str) -> dict:
    url = url.strip()
    p = urlsplit(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    n = len(url) or 1
    ip = _is_ip(host)
    values = [
        len(url), len(host), len(p.path), host.count("."), host.count("-"),
        sum(c.isdigit() for c in url), int("@" in p.netloc),
        0 if ip else max(host.removeprefix("www.").count(".") - 1, 0),
        int(ip), int(p.scheme == "https"), sum(w in url.lower() for w in WORDS),
        -sum(c / n * math.log2(c / n) for c in Counter(url).values()),
        int("xn--" in host), int(host in SHORTENERS), len(p.query),
    ]
    return dict(zip(NAMES, values))
