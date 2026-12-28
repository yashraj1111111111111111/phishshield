"""Strictly offline lexical URL feature extraction (26 features, zero network calls)."""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "shorturl.at"}
_ABUSED_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan", ".vip", ".icu", ".buzz")
_DANGEROUS_EXTS = (".apk", ".exe", ".zip", ".scr", ".bat")
_KEYWORDS = ("verify", "login", "secure", "account", "update", "free", "bonus")


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def url_features(url: str) -> list[float]:
    raw = str(url or "").strip()
    has_scheme = "://" in raw
    candidate = raw if has_scheme else f"https://{raw}"
    host = ""
    path = ""
    query = ""
    scheme = "https"
    has_explicit_port = False

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        query = parsed.query or ""
        scheme = (parsed.scheme or "https").lower()
        has_explicit_port = parsed.port is not None
    except ValueError:
        scheme = "http" if candidate.lower().startswith("http://") else "https"

    lowered = raw.lower()
    is_ip = _is_ip_literal(host)
    host_digits = sum(ch.isdigit() for ch in host)
    digit_ratio = (host_digits / len(host)) if host else 0.0
    is_shortener = float(host in _SHORTENERS)
    has_abused_tld = float(bool(host) and any(host.endswith(tld) for tld in _ABUSED_TLDS))
    has_dangerous_ext = float(any(path.endswith(ext) for ext in _DANGEROUS_EXTS))
    has_punycode_or_unicode = float("xn--" in host or any(ord(ch) > 127 for ch in host))
    subdomain_dots = 0 if is_ip else host.count(".")

    return [
        float(len(raw)),
        float(len(host)),
        float(len(path)),
        float(len(query)),
        float(subdomain_dots),
        float(host.count("-")),
        float(raw.count("/")),
        float(raw.count("%")),
        float(raw.count("@")),
        float(query.count("&") + (1 if "=" in query else 0)),
        float(digit_ratio),
        float(_shannon_entropy(host)),
        float(scheme != "https"),
        float(is_ip),
        float(has_explicit_port),
        has_punycode_or_unicode,
        is_shortener,
        has_abused_tld,
        has_dangerous_ext,
        *[float(term in lowered) for term in _KEYWORDS],
    ]
