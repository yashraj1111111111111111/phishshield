import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

SUSPICIOUS_WORDS = {
    "verify",
    "urgent",
    "kyc",
    "otp",
    "reward",
    "claim",
    "prize",
    "blocked",
    "password",
    "payment",
    "parcel",
    "click here",
    "limited time",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "shorturl.at"}
ABUSED_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan", ".vip", ".icu", ".buzz")
DANGEROUS_DOWNLOAD_EXTS = (".apk", ".exe", ".zip", ".scr", ".bat")

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk"),
    "google": ("google.com", "google.co.in", "accounts.google.com", "pay.google.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "paypal": ("paypal.com",),
    "netflix": ("netflix.com",),
    "apple": ("apple.com", "icloud.com"),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "whatsapp": ("whatsapp.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com", "icici.com"),
    "axis": ("axisbank.com", "axisbank.co.in"),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com",),
    "flipkart": ("flipkart.com",),
    "irctc": ("irctc.co.in", "irctc.com"),
    "epfo": ("epfindia.gov.in",),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
}

MESSAGE_SCAM_RULES: list[tuple[str, int, re.Pattern[str], str]] = [
    (
        "digital_arrest",
        35,
        re.compile(
            r"\b(?:cbi|cyber\s*crime|cyber\s*police|arrest\s*warrant|digital\s*arrest|"
            r"parcel\s*seized|customs\s*department|narcotics|money\s*laundering|"
            r"legal\s*action|court\s*notice|trai|sim\s*disconnected)\b",
            flags=re.IGNORECASE,
        ),
        "Impersonates police, customs, or government authorities to create fear and pressure you into paying.",
    ),
    (
        "upi_qr",
        35,
        re.compile(
            r"\b(?:upi\s*pin|enter\s*pin|scan\s*qr|receive\s*money|claim\s*cashback|"
            r"collect\s*request|refund\s*approved|payment\s*request|paytm\s*cashback|"
            r"gpay\s*reward|phonepe\s*reward)\b",
            flags=re.IGNORECASE,
        ),
        "Tries to trick you into entering your UPI PIN or scanning a QR code. You never need a PIN or QR scan to receive money.",
    ),
    (
        "apk_challan",
        40,
        re.compile(
            r"(?:\.apk\b|\b(?:install\s*app|download\s*app|e-?challan|traffic\s*challan|"
            r"rto|pm\s*kisan|apk\s*file|update\s*app\s*via\s*link)\b)",
            flags=re.IGNORECASE,
        ),
        "Mentions downloading an app or .APK file outside official app stores, which can install spyware and steal your OTPs.",
    ),
    (
        "remote_access",
        35,
        re.compile(
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|share\s*screen|"
            r"remote\s*access|support\s*code)\b",
            flags=re.IGNORECASE,
        ),
        "Asks you to share your screen or install a remote-access app, which allows scammers to watch your screen and steal bank details.",
    ),
]

_URGENCY_RE = re.compile(r"\b(today|immediately|within \d+ hours?|last chance)\b", flags=re.IGNORECASE)
_SENSITIVE_INFO_RE = re.compile(r"\b(otp|cvv|pin|password)\b", flags=re.IGNORECASE)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")
_URL_LURE_TOKENS = (
    "verify",
    "login",
    "signin",
    "secure",
    "security",
    "kyc",
    "update",
    "alert",
    "bank",
    "pay",
    "auth",
    "support",
    "account",
    "online",
    "netbanking",
    "refund",
    "reward",
    "help",
    "desk",
    "care",
    "service",
    "portal",
    "bill",
    "official",
    "app",
    "india",
)
_BRAND_LURE_ALT = "|".join(_URL_LURE_TOKENS)
_SUSPICIOUS_WORD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (word, re.compile(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])"))
    for word in sorted(SUSPICIOUS_WORDS)
)
_MULTI_PART_TLDS = (".co.in", ".gov.in", ".bank.in", ".org.in", ".ac.in", ".net.in", ".co.uk", ".org.uk", ".com.au")
_UPI_URI_RE = re.compile(r"upi://pay\?[^\s]+", flags=re.IGNORECASE)
_UPI_TRAP_WORDS_RE = re.compile(
    r"\b(refund|cashback|prize|lottery|reward|claim|winner|receive|reversal)\b",
    flags=re.IGNORECASE,
)
_UPI_OFFICIAL_CLAIM_RE = re.compile(
    r"(?:\b(?:sbi|hdfc|icici|axis|paytm|phonepe|gpay|kyc|govt|irctc|tax)\b|electricity|bescom|msedcl|challan)",
    flags=re.IGNORECASE,
)
_EMAIL_HEADER_LINE_RE = re.compile(
    r"^(From|Reply-To|Return-Path|Authentication-Results|Received-SPF):\s*(.+)$",
    flags=re.IGNORECASE | re.MULTILINE,
)
_EMAIL_DOMAIN_RE = re.compile(r"@([a-z0-9.-]+\.[a-z]{2,})", flags=re.IGNORECASE)
_EMAIL_AUTH_FAIL_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(fail|softfail)\b", flags=re.IGNORECASE)
_BARE_DOMAIN_TLDS = "|".join(tld.lstrip(".") for tld in ABUSED_TLDS) + "|com|in|org|net|co\\.in"
_MESSAGE_URL_RE = re.compile(
    rf"(?:(?:https?://|www\.)[^\s]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:{_BARE_DOMAIN_TLDS})(?:/[^\s]*)?)",
    flags=re.IGNORECASE,
)


@dataclass
class ScanResult:
    score: int
    level: str
    reasons: list[str]
    content_type: str
    technical_details: dict[str, Any] = field(default_factory=dict)
    matched_terms: list[str] = field(default_factory=list)


def _is_ip(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_official_host(host: str, official_domains: tuple[str, ...]) -> bool:
    """Return True if host matches an official domain or one of its subdomains."""
    return any(host == domain or host.endswith(f".{domain}") for domain in official_domains)


def _registrable_domain(host: str) -> str:
    """Extract an approximate registrable domain for same-org comparisons offline."""
    cleaned = host.lower().strip(".")
    if not cleaned or _is_ip(cleaned):
        return cleaned
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) <= 2:
        return cleaned
    if any(cleaned.endswith(suffix) for suffix in _MULTI_PART_TLDS) and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _matches_brand_impersonation(host: str, brand: str) -> bool:
    """Match brand at domain token boundaries or paired with lure tokens (avoids taxis/amazonas FPs)."""
    escaped = re.escape(brand)
    if re.search(rf"(?:^|[.-]){escaped}(?:$|[.-])", host):
        return True
    if re.search(rf"(?:{escaped}(?:{_BRAND_LURE_ALT})|(?:{_BRAND_LURE_ALT}){escaped})", host):
        return True
    return False


def _match_suspicious_words(text: str) -> list[str]:
    """Return suspicious terms matched on alphanumeric token boundaries."""
    return [word for word, pat in _SUSPICIOUS_WORD_PATTERNS if pat.search(text)]


def _extract_message_urls(message: str) -> list[str]:
    """Extract explicit URLs and bare suspicious-TLD domains from message text."""
    return [match.group(0).rstrip(".,;:!?)") for match in _MESSAGE_URL_RE.finditer(message)]


def _has_mixed_or_non_ascii_host(host: str) -> bool:
    """Detect non-ASCII homograph characters (e.g. Cyrillic lookalikes) in a domain host."""
    return any(ord(ch) > 127 for ch in host)


def _host_scripts(host: str) -> set[str]:
    """Return Unicode script families present in a host (e.g. LATIN, CYRILLIC)."""
    scripts: set[str] = set()
    for ch in host:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split(" ", 1)[0])
    return scripts


def _defang_url(url: str) -> str:
    """Convert a clickable URL into a safe non-clickable de-fanged representation."""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    return defanged.replace(".", "[.]")


def _extract_url_facts(url: str) -> dict[str, Any]:
    """Extract lexical URL facts from submitted text without any network or DNS lookup."""
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    candidate = url if has_explicit_scheme else f"https://{url}"

    scheme = "not specified"
    https_status = "not specified"
    if has_explicit_scheme:
        explicit_scheme = url.split("://", 1)[0].lower()
        scheme = explicit_scheme if explicit_scheme in {"http", "https"} else explicit_scheme
        https_status = "yes" if explicit_scheme == "https" else "no"

    host = ""
    path = candidate.split("?", 1)[0].split("#", 1)[0].lower()
    port: int | str = "Not specified"
    malformed = False

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        if parsed.port is not None:
            port = parsed.port
    except ValueError:
        malformed = True
        netloc = candidate.split("://", 1)[-1].split("/", 1)[0]
        port_match = re.search(r":(\d+)$", netloc)
        if port_match:
            port = int(port_match.group(1))

    is_ip = bool(host and _is_ip(host))
    if is_ip:
        host_type = "ip_address"
        tld = "Not applicable (IP address)"
        subdomain_count: int | str = 0
    elif host:
        host_type = "domain"
        parts = [p for p in host.split(".") if p]
        tld = f".{parts[-1]}" if len(parts) >= 2 else "Not specified"
        subdomain_count = max(0, len(parts) - 2)
    else:
        host_type = "not_specified"
        tld = "Not specified"
        subdomain_count = "Not specified"

    return {
        "parsed_host": host or "Not specified",
        "host_type": host_type,
        "port": port,
        "scheme": scheme,
        "https": https_status,
        "top_level_domain": tld,
        "url_length": len(url),
        "subdomain_count": subdomain_count,
        "defanged_url": _defang_url(url),
        "_candidate": candidate,
        "_path": path,
        "_malformed": malformed,
        "_effective_scheme": "http" if scheme == "http" else "https",
    }


def _url_findings(url: str) -> tuple[list[tuple[str, str, int, str]], dict[str, Any], list[str]]:
    facts = _extract_url_facts(url)
    findings: list[tuple[str, str, int, str]] = []
    matched: list[str] = []
    candidate = facts["_candidate"]
    host = "" if facts["parsed_host"] == "Not specified" else facts["parsed_host"]
    path = facts["_path"]
    full_url = candidate.lower()

    if facts["_malformed"]:
        findings.append(("url_malformed_host", "url", 15, "The link has malformed brackets or host formatting."))
    if facts["scheme"] == "http" or facts["_effective_scheme"] != "https":
        findings.append(("url_no_https", "url", 15, "The link does not use HTTPS, so its connection may not be protected."))
        matched.append("http://")
    if host and _is_ip(host):
        findings.append(("url_raw_ip", "url", 40, "The link uses a raw IP address instead of a normal website name."))
        matched.append(host)
    if facts["port"] != "Not specified":
        findings.append(("url_explicit_port", "url", 10, f"The link specifies an explicit port (:{facts['port']}), which is uncommon for standard websites."))
        matched.append(f":{facts['port']}")
    if host and ("xn--" in host):
        findings.append(("url_punycode", "url", 25, "Uses Punycode (xn--) encoding in the domain, which can hide look-alike non-ASCII characters."))
        matched.append("xn--")
    if host and _has_mixed_or_non_ascii_host(host):
        scripts = sorted(_host_scripts(host))
        script_desc = ", ".join(scripts) if scripts else "non-ASCII"
        findings.append(
            (
                "url_homograph_spoof",
                "url",
                35,
                f"Contains non-ASCII or mixed-script characters ({script_desc}) in the domain, a homograph trick to imitate trusted brands.",
            )
        )
        matched.append(host)
    if host in SHORTENERS:
        findings.append(("url_shortener", "url", 20, "This is a shortened link, which can hide its real destination."))
        matched.append(host)
    if host and any(host.endswith(tld) for tld in ABUSED_TLDS):
        findings.append(("url_abused_tld", "url", 20, "Uses a domain extension (like .xyz or .top) frequently abused by temporary scam websites."))
        matched.append(facts["top_level_domain"])
    if path.endswith(DANGEROUS_DOWNLOAD_EXTS):
        findings.append(("url_executable_download", "url", 45, "Links directly to a downloadable app or executable file (.apk/.exe) instead of a standard webpage."))
        ext = next((e for e in DANGEROUS_DOWNLOAD_EXTS if path.endswith(e)), ".apk")
        matched.append(ext)
    if len(candidate) > 100:
        findings.append(("url_excessive_length", "url", 10, "The link is unusually long, which can be used to hide a misleading destination."))
    if "%" in candidate or "@" in candidate:
        findings.append(("url_obfuscation_chars", "url", 15, "The link contains encoded characters or an @ symbol that can obscure the true destination."))
    reg_domain = _registrable_domain(host) if host and not _is_ip(host) else ""
    extra_subdomains = (
        len([p for p in host[: -(len(reg_domain) + 1)].split(".") if p])
        if reg_domain and host != reg_domain and host.endswith(f".{reg_domain}")
        else 0
    )
    if extra_subdomains >= 2:
        findings.append(("url_many_subdomains", "url", 10, "The link has many subdomains, a pattern often used to imitate trusted sites."))
    if host.count("-") >= 2:
        findings.append(("url_hyphen_stacking", "url", 15, "The website domain contains multiple hyphens, a common trick used to make fake links look official."))
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if _matches_brand_impersonation(host, brand) and not _is_official_host(host, official_domains):
            findings.append(
                (
                    "url_brand_impersonation",
                    "url",
                    30,
                    f"Contains a well-known brand or service name ('{brand}') inside an unofficial web address to impersonate a trusted organization.",
                )
            )
            matched.append(brand)
            break
    word_hits = _match_suspicious_words(full_url)
    if word_hits:
        findings.append(
            (
                "url_pressure_keywords",
                "url",
                min(20, 5 * len(word_hits)),
                f"The link contains pressure-related terms: {', '.join(word_hits[:4])}.",
            )
        )
        matched.extend(word_hits[:4])
    return findings, facts, matched


def _inspect_upi_intent(uri: str, full_text: str) -> tuple[list[tuple[str, str, int, str]], dict[str, str], list[str]]:
    """Parse a upi://pay?... URI offline and flag cashback/collect traps or VPA mismatches."""
    parsed = urlparse(uri)
    params = parse_qs(parsed.query)
    pa = (params.get("pa") or [""])[0].strip()
    pn = (params.get("pn") or [""])[0].strip()
    am = (params.get("am") or [""])[0].strip()
    tn = (params.get("tn") or [""])[0].strip()
    details = {"pa": pa or "Not specified", "pn": pn or "Not specified", "am": am or "Not specified", "tn": tn or "Not specified"}
    findings: list[tuple[str, str, int, str]] = []
    matched: list[str] = [uri]

    combined_note = f"{tn} {pn} {full_text}".strip()
    trap_hits = _UPI_TRAP_WORDS_RE.findall(combined_note)
    if trap_hits:
        findings.append(
            (
                "upi_collect_trap",
                "message",
                35,
                "UPI payment link asks for payment while claiming a refund, cashback, or prize—UPI links always debit your account.",
            )
        )
        matched.extend(trap_hits)

    claim_hits = _UPI_OFFICIAL_CLAIM_RE.findall(f"{tn} {pn}")
    if pa and "@" in pa:
        local_part = pa.split("@", 1)[0].lower()
        if claim_hits and not any(c.lower() in local_part for c in claim_hits):
            findings.append(
                (
                    "upi_vpa_mismatch",
                    "message",
                    25,
                    "UPI payee address (VPA) does not match an official organization or claimed purpose.",
                )
            )
            matched.append(pa)
    elif pa:
        findings.append(
            (
                "upi_vpa_mismatch",
                "message",
                25,
                "UPI payee address (VPA) does not match an official organization or claimed purpose.",
            )
        )
        matched.append(pa)

    return findings, details, matched


def _inspect_email_headers(message: str) -> tuple[list[tuple[str, str, int, str]], dict[str, Any] | None, list[str]]:
    """Analyze pasted email/.eml headers offline for From/Reply-To/Return-Path spoofing and SPF/DKIM/DMARC fails."""
    header_matches = _EMAIL_HEADER_LINE_RE.findall(message)
    if len(header_matches) < 2:
        return [], None, []

    headers: dict[str, str] = {}
    for name, val in header_matches:
        key = name.lower()
        headers[key] = f"{headers.get(key, '')} {val}".strip()

    def _first_domain(header_val: str) -> str:
        m = _EMAIL_DOMAIN_RE.search(header_val or "")
        return m.group(1).lower() if m else ""

    from_domain = _first_domain(headers.get("from", ""))
    reply_domain = _first_domain(headers.get("reply-to", ""))
    return_domain = _first_domain(headers.get("return-path", ""))
    auth_text = f"{headers.get('authentication-results', '')} {headers.get('received-spf', '')}"
    auth_fails = [f"{proto.upper()}={status.lower()}" for proto, status in _EMAIL_AUTH_FAIL_RE.findall(auth_text)]

    findings: list[tuple[str, str, int, str]] = []
    matched: list[str] = []

    from_base = _registrable_domain(from_domain)
    reply_base = _registrable_domain(reply_domain)
    return_base = _registrable_domain(return_domain)

    if from_domain and reply_domain and from_base != reply_base:
        findings.append(
            (
                "email_reply_to_mismatch",
                "message",
                30,
                f"Email From ({from_domain}) and Reply-To ({reply_domain}) domains do not match, a common email spoofing tactic.",
            )
        )
        matched.extend([from_domain, reply_domain])

    if from_domain and return_domain and from_base != return_base:
        findings.append(
            (
                "email_return_path_mismatch",
                "message",
                20,
                f"Email From ({from_domain}) and Return-Path ({return_domain}) domains differ, indicating the sender may be spoofed.",
            )
        )
        matched.append(return_domain)

    if auth_fails:
        findings.append(
            (
                "email_auth_fail",
                "message",
                35,
                f"Email authentication headers (SPF/DKIM/DMARC) show verification failure ({', '.join(auth_fails)}).",
            )
        )
        matched.extend(auth_fails)

    email_info = {
        "from_domain": from_domain or "Not specified",
        "reply_to_domain": reply_domain or "Not specified",
        "return_path_domain": return_domain or "Not specified",
        "auth_failures": auth_fails,
    }
    return findings, email_info, matched


def _message_findings(
    message: str,
) -> tuple[list[tuple[str, str, int, str]], dict[str, Any] | None, list[str], dict[str, str] | None, dict[str, Any] | None]:
    findings: list[tuple[str, str, int, str]] = []
    matched: list[str] = []
    upi_details: dict[str, str] | None = None
    email_headers: dict[str, Any] | None = None

    if _ZERO_WIDTH_RE.search(message):
        findings.append(
            (
                "msg_zero_width_obfuscation",
                "message",
                20,
                "Contains invisible zero-width characters, a trick used to bypass text filters.",
            )
        )
    # Strip invisible zero-width characters before running downstream keyword/scam checks.
    normalized_message = _ZERO_WIDTH_RE.sub("", message)
    lowered = normalized_message.lower()

    hits = _match_suspicious_words(lowered)
    if hits:
        findings.append(
            (
                "msg_scam_keywords",
                "message",
                min(35, 6 * len(hits)),
                f"The message uses scam-associated language: {', '.join(hits[:5])}.",
            )
        )
        matched.extend(hits[:5])

    sensitive_hits = _SENSITIVE_INFO_RE.findall(lowered)
    has_sensitive = bool(sensitive_hits)
    if has_sensitive:
        findings.append(("msg_sensitive_info", "message", 30, "The message asks for sensitive authentication or payment information."))
        matched.extend(sensitive_hits)

    urgency_hits = _URGENCY_RE.findall(lowered)
    has_urgency = bool(urgency_hits) or any(w in hits for w in ("blocked", "urgent", "kyc", "limited time"))
    if urgency_hits:
        findings.append(("msg_urgency_pressure", "message", 15, "The message creates urgency, a common social-engineering tactic."))
        matched.extend(urgency_hits)

    matched_categories: set[str] = set()
    for category, weight, pattern, reason in MESSAGE_SCAM_RULES:
        category_hits = pattern.findall(normalized_message)
        if category_hits:
            matched_categories.add(category)
            findings.append((f"msg_{category}", "message", weight, reason))
            matched.extend(category_hits)

    upi_uris = _UPI_URI_RE.findall(normalized_message)
    seen_upi: set[str] = set()
    for upi_uri in upi_uris:
        upi_key = upi_uri.lower()
        if upi_key in seen_upi:
            continue
        seen_upi.add(upi_key)
        u_findings, u_details, u_matched = _inspect_upi_intent(upi_uri, normalized_message)
        if upi_details is None:
            upi_details = u_details
        findings.extend(u_findings)
        matched.extend(u_matched)

    e_findings, email_headers, e_matched = _inspect_email_headers(normalized_message)
    findings.extend(e_findings)
    matched.extend(e_matched)

    raw_urls = _extract_message_urls(normalized_message)
    urls: list[str] = []
    seen_urls: set[str] = set()
    for url in raw_urls:
        url_key = url.lower()
        if url_key not in seen_urls:
            seen_urls.add(url_key)
            urls.append(url)

    primary_url_facts: dict[str, Any] | None = None
    for idx, url in enumerate(urls):
        url_findings, facts, url_matched = _url_findings(url)
        if idx == 0:
            primary_url_facts = facts
        findings.extend(url_findings)
        matched.extend(url_matched)
        matched.append(url)

    has_threat = has_urgency or ("digital_arrest" in matched_categories)
    has_action = has_sensitive or bool(urls) or bool(upi_uris) or bool(matched_categories & {"upi_qr", "apk_challan", "remote_access"})
    if has_threat and has_action:
        findings.append(
            (
                "combo_threat_plus_action",
                "combo",
                15,
                "Combines urgent pressure or legal threats with a request for sensitive action (OTP, PIN, app install, or link).",
            )
        )
    return findings, primary_url_facts, matched, upi_details, email_headers


def _build_technical_details(
    findings: list[tuple[str, str, int, str]],
    url_facts: dict[str, Any] | None,
    upi_details: dict[str, str] | None = None,
    email_headers: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build structured text-only technical details from parsed URL facts and triggered rules."""
    url_indicators = [reason for _, cat, _, reason in findings if cat == "url"]
    message_indicators = [reason for _, cat, _, reason in findings if cat in {"message", "combo"}]
    triggered_rules = [
        {"rule_id": rule_id, "category": category, "score": weight, "reason": reason}
        for rule_id, category, weight, reason in findings
    ]
    return {
        "parsed_host": url_facts["parsed_host"] if url_facts else "Not applicable (message without URL)",
        "host_type": url_facts["host_type"] if url_facts else "not_applicable",
        "port": url_facts["port"] if url_facts else "Not specified",
        "scheme": url_facts["scheme"] if url_facts else "not specified",
        "https": url_facts["https"] if url_facts else "not specified",
        "top_level_domain": url_facts["top_level_domain"] if url_facts else "Not applicable",
        "url_length": url_facts["url_length"] if url_facts else None,
        "subdomain_count": url_facts["subdomain_count"] if url_facts else None,
        "defanged_url": url_facts["defanged_url"] if url_facts else None,
        "upi_details": upi_details,
        "email_headers": email_headers,
        "detected_url_indicators": url_indicators,
        "detected_message_indicators": message_indicators,
        "triggered_rules": triggered_rules,
    }


def _looks_like_url(content: str) -> bool:
    """Distinguish URL-like tokens from plain single words (e.g. 'hello' or 'urgent')."""
    if " " in content or "\n" in content or "\t" in content:
        return False
    lowered = content.lower()
    if lowered.startswith("upi://"):
        return False
    if not re.fullmatch(r"(?:[a-zA-Z][a-zA-Z0-9+.-]*://)?[^\s/]+(?:/[^\s]*)?", content):
        return False
    return "://" in content or "." in content or content.startswith("[")


def scan(content: str) -> ScanResult:
    content = content.strip()
    looks_like_url = _looks_like_url(content)
    upi_details: dict[str, str] | None = None
    email_headers: dict[str, Any] | None = None
    if looks_like_url:
        findings, url_facts, raw_matched = _url_findings(content)
    else:
        findings, url_facts, raw_matched, upi_details, email_headers = _message_findings(content)

    score = min(100, sum(weight for _, _, weight, _ in findings))
    if score >= 60:
        level = "Dangerous"
    elif score >= 25:
        level = "Suspicious"
    else:
        level = "Low Risk"
    reasons = [reason for _, _, _, reason in findings] or [
        "No common phishing indicators were found in the text, though the destination itself is unverified and not guaranteed to be safe."
    ]
    deduped_terms: list[str] = []
    seen_lower: set[str] = set()
    for term in sorted({t.strip() for t in raw_matched if t and t.strip()}, key=len, reverse=True):
        low = term.lower()
        if low not in seen_lower:
            seen_lower.add(low)
            deduped_terms.append(term)

    technical_details = _build_technical_details(findings, url_facts, upi_details=upi_details, email_headers=email_headers)
    return ScanResult(
        score=score,
        level=level,
        reasons=reasons,
        content_type="url" if looks_like_url else "message",
        technical_details=technical_details,
        matched_terms=deduped_terms,
    )
