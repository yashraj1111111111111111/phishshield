(function (root) {
  const SUSPICIOUS_WORDS = [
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
  ];
  const SHORTENERS = new Set([
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
  ]);
  const ABUSED_TLDS = [
    ".xyz",
    ".top",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".click",
    ".loan",
    ".vip",
    ".icu",
    ".buzz",
  ];
  const DANGEROUS_DOWNLOAD_EXTS = [".apk", ".exe", ".zip", ".scr", ".bat"];

  const BRAND_OFFICIAL_DOMAINS = {
    amazon: ["amazon.com", "amazon.in", "amazon.co.uk"],
    google: ["google.com", "google.co.in", "accounts.google.com", "pay.google.com"],
    microsoft: ["microsoft.com", "live.com", "office.com"],
    paypal: ["paypal.com"],
    netflix: ["netflix.com"],
    apple: ["apple.com", "icloud.com"],
    instagram: ["instagram.com"],
    facebook: ["facebook.com", "fb.com"],
    whatsapp: ["whatsapp.com"],
    sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
    hdfc: ["hdfcbank.com", "hdfc.com"],
    icici: ["icicibank.com", "icici.com"],
    axis: ["axisbank.com", "axisbank.co.in"],
    paytm: ["paytm.com"],
    phonepe: ["phonepe.com"],
    gpay: ["pay.google.com"],
    flipkart: ["flipkart.com"],
    irctc: ["irctc.co.in", "irctc.com"],
    epfo: ["epfindia.gov.in"],
    uidai: ["uidai.gov.in"],
    aadhaar: ["uidai.gov.in"],
  };

  const MESSAGE_SCAM_RULES = [
    [
      "digital_arrest",
      35,
      /\b(?:cbi|cyber\s*crime|cyber\s*police|arrest\s*warrant|digital\s*arrest|parcel\s*seized|customs\s*department|narcotics|money\s*laundering|legal\s*action|court\s*notice|trai|sim\s*disconnected)\b/i,
      "Impersonates police, customs, or government authorities to create fear and pressure you into paying.",
    ],
    [
      "upi_qr",
      35,
      /\b(?:upi\s*pin|enter\s*pin|scan\s*qr|receive\s*money|claim\s*cashback|collect\s*request|refund\s*approved|payment\s*request|paytm\s*cashback|gpay\s*reward|phonepe\s*reward)\b/i,
      "Tries to trick you into entering your UPI PIN or scanning a QR code. You never need a PIN or QR scan to receive money.",
    ],
    [
      "apk_challan",
      40,
      /(?:\.apk\b|\b(?:install\s*app|download\s*app|e-?challan|traffic\s*challan|rto|pm\s*kisan|apk\s*file|update\s*app\s*via\s*link)\b)/i,
      "Mentions downloading an app or .APK file outside official app stores, which can install spyware and steal your OTPs.",
    ],
    [
      "remote_access",
      35,
      /\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*share|share\s*screen|remote\s*access|support\s*code)\b/i,
      "Asks you to share your screen or install a remote-access app, which allows scammers to watch your screen and steal bank details.",
    ],
  ];

  const URGENCY_RE = /\b(today|immediately|within \d+ hours?|last chance)\b/i;
  const SENSITIVE_INFO_RE = /\b(otp|cvv|pin|password)\b/i;
  const ZERO_WIDTH_RE = /[\u200b\u200c\u200d\u2060\ufeff]/;
  const ZERO_WIDTH_GLOBAL_RE = /[\u200b\u200c\u200d\u2060\ufeff]/g;
  const URL_LURE_TOKENS = [
    "verify", "login", "signin", "secure", "security", "kyc", "update", "alert",
    "bank", "pay", "auth", "support", "account", "online", "netbanking", "refund",
    "reward", "help", "desk", "care", "service", "portal", "bill", "official", "app", "india",
  ];
  const BRAND_LURE_ALT = URL_LURE_TOKENS.join("|");
  const MULTI_PART_TLDS = [".co.in", ".gov.in", ".bank.in", ".org.in", ".ac.in", ".net.in", ".co.uk", ".org.uk", ".com.au"];
  const SUSPICIOUS_WORD_PATTERNS = [...SUSPICIOUS_WORDS]
    .sort()
    .map((word) => {
      const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return [word, new RegExp(`(?<![a-z0-9])${escaped}(?![a-z0-9])`)];
    });
  const UPI_URI_RE = /upi:\/\/pay\?[^\s]+/gi;
  const UPI_TRAP_WORDS_RE = /\b(refund|cashback|prize|lottery|reward|claim|winner|receive|reversal)\b/i;
  const UPI_OFFICIAL_CLAIM_RE = /(?:\b(?:sbi|hdfc|icici|axis|paytm|phonepe|gpay|kyc|govt|irctc|tax)\b|electricity|bescom|msedcl|challan)/gi;
  const EMAIL_HEADER_LINE_RE = /^(From|Reply-To|Return-Path|Authentication-Results|Received-SPF):\s*(.+)$/gim;
  const EMAIL_DOMAIN_RE = /@([a-z0-9.-]+\.[a-z]{2,})/i;
  const EMAIL_AUTH_FAIL_RE = /\b(spf|dkim|dmarc)\s*=\s*(fail|softfail)\b/gi;
  const BARE_DOMAIN_TLDS = ABUSED_TLDS.map((t) => t.slice(1)).join("|") + "|com|in|org|net|co\\.in";
  const MESSAGE_URL_RE = new RegExp(
    `(?:(?:https?://|www\\.)[^\\s]+|\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:${BARE_DOMAIN_TLDS})(?:/[^\\s]*)?)`,
    "gi",
  );

  function isIpv4(hostname) {
    const parts = hostname.split(".");
    if (parts.length !== 4) return false;
    return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
  }

  function isIpAddress(hostname) {
    if (!hostname) return false;
    if (isIpv4(hostname)) return true;
    return hostname.includes(":");
  }

  function isOfficialHost(host, officialDomains) {
    return officialDomains.some((domain) => host === domain || host.endsWith(`.${domain}`));
  }

  function registrableDomain(host) {
    const cleaned = String(host || "").toLowerCase().replace(/^\.+|\.+$/g, "");
    if (!cleaned || isIpAddress(cleaned)) return cleaned;
    const parts = cleaned.split(".").filter(Boolean);
    if (parts.length <= 2) return cleaned;
    if (MULTI_PART_TLDS.some((suffix) => cleaned.endsWith(suffix)) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  function matchesBrandImpersonation(host, brand) {
    const escaped = brand.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`(?:^|[.-])${escaped}(?:$|[.-])`).test(host)) return true;
    return new RegExp(`(?:${escaped}(?:${BRAND_LURE_ALT})|(?:${BRAND_LURE_ALT})${escaped})`).test(host);
  }

  function matchSuspiciousWords(text) {
    return SUSPICIOUS_WORD_PATTERNS.filter(([, pat]) => pat.test(text)).map(([word]) => word);
  }

  function hasNonAsciiHost(rawHost) {
    for (let i = 0; i < rawHost.length; i += 1) {
      if (rawHost.charCodeAt(i) > 127) return true;
    }
    return false;
  }

  function extractRawHost(candidate) {
    const afterScheme = candidate.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
    const authority = afterScheme.split(/[/?#]/, 1)[0] || "";
    const withoutUser = authority.includes("@") ? authority.slice(authority.lastIndexOf("@") + 1) : authority;
    if (withoutUser.startsWith("[")) {
      const end = withoutUser.indexOf("]");
      return (end >= 0 ? withoutUser.slice(1, end) : withoutUser.slice(1)).toLowerCase();
    }
    return withoutUser.replace(/:\d+$/, "").toLowerCase();
  }

  function urlReasons(url) {
    const findings = [];
    const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(url);
    const candidate = hasExplicitScheme ? url : `https://${url}`;
    const explicitScheme = hasExplicitScheme ? url.split("://", 1)[0].toLowerCase() : "not specified";
    const effectiveScheme = explicitScheme === "http" ? "http" : "https";

    let host = "";
    let path = candidate.split("?", 1)[0].split("#", 1)[0].toLowerCase();
    let explicitPort = null;
    let malformed = false;
    const rawHost = extractRawHost(candidate);

    try {
      const parsed = new URL(candidate);
      host = (parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
      path = (parsed.pathname || "").toLowerCase();
      if (parsed.port) {
        explicitPort = Number(parsed.port);
      } else {
        // URL() omits default ports (:80 / :443); detect explicit port in authority to match Python urlparse.
        const authority = candidate.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "").split(/[/?#]/, 1)[0] || "";
        const portMatch = authority.match(/:(\d+)$/);
        if (portMatch) explicitPort = Number(portMatch[1]);
      }
    } catch {
      malformed = true;
      const authority = candidate.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "").split(/[/?#]/, 1)[0] || "";
      const portMatch = authority.match(/:(\d+)$/);
      if (portMatch) explicitPort = Number(portMatch[1]);
    }

    const fullUrl = candidate.toLowerCase();
    if (malformed) {
      findings.push([15, "The link has malformed brackets or host formatting."]);
    }
    if (explicitScheme === "http" || effectiveScheme !== "https") {
      findings.push([15, "The link does not use HTTPS, so its connection may not be protected."]);
    }
    if (host && isIpAddress(host)) {
      findings.push([40, "The link uses a raw IP address instead of a normal website name."]);
    }
    if (explicitPort !== null && Number.isFinite(explicitPort)) {
      findings.push([10, `The link specifies an explicit port (:${explicitPort}), which is uncommon for standard websites.`]);
    }
    if (rawHost && rawHost.includes("xn--")) {
      findings.push([25, "Uses Punycode (xn--) encoding in the domain, which can hide look-alike non-ASCII characters."]);
    }
    if (hasNonAsciiHost(rawHost)) {
      findings.push([35, "Contains non-ASCII or mixed-script characters in the domain, a homograph trick to imitate trusted brands."]);
    }
    if (SHORTENERS.has(host)) {
      findings.push([20, "This is a shortened link, which can hide its real destination."]);
    }
    if (host && ABUSED_TLDS.some((tld) => host.endsWith(tld))) {
      findings.push([20, "Uses a domain extension (like .xyz or .top) frequently abused by temporary scam websites."]);
    }
    if (DANGEROUS_DOWNLOAD_EXTS.some((ext) => path.endsWith(ext))) {
      findings.push([45, "Links directly to a downloadable app or executable file (.apk/.exe) instead of a standard webpage."]);
    }
    if (candidate.length > 100) {
      findings.push([10, "The link is unusually long, which can be used to hide a misleading destination."]);
    }
    if (candidate.includes("%") || candidate.includes("@")) {
      findings.push([15, "The link contains encoded characters or an @ symbol that can obscure the true destination."]);
    }
    const checkHost = rawHost || host;
    const regDomain = checkHost && !isIpAddress(host) ? registrableDomain(checkHost) : "";
    const extraSubdomains =
      regDomain && checkHost !== regDomain && checkHost.endsWith(`.${regDomain}`)
        ? checkHost.slice(0, -(regDomain.length + 1)).split(".").filter(Boolean).length
        : 0;
    if (extraSubdomains >= 2) {
      findings.push([10, "The link has many subdomains, a pattern often used to imitate trusted sites."]);
    }
    if (((rawHost || host).match(/-/g) || []).length >= 2) {
      findings.push([15, "The website domain contains multiple hyphens, a common trick used to make fake links look official."]);
    }
    for (const [brand, officialDomains] of Object.entries(BRAND_OFFICIAL_DOMAINS)) {
      if (matchesBrandImpersonation(host, brand) && !isOfficialHost(host, officialDomains)) {
        findings.push([
          30,
          `Contains a well-known brand or service name ('${brand}') inside an unofficial web address to impersonate a trusted organization.`,
        ]);
        break;
      }
    }
    const wordHits = matchSuspiciousWords(fullUrl);
    if (wordHits.length > 0) {
      findings.push([
        Math.min(20, 5 * wordHits.length),
        `The link contains pressure-related terms: ${wordHits.slice(0, 4).join(", ")}.`,
      ]);
    }
    return findings;
  }

  function inspectUpiIntent(uri, fullText) {
    const findings = [];
    let params;
    try {
      params = new URL(uri).searchParams;
    } catch {
      return findings;
    }
    const pa = (params.get("pa") || "").trim();
    const pn = (params.get("pn") || "").trim();
    const tn = (params.get("tn") || "").trim();
    const combinedNote = `${tn} ${pn} ${fullText}`.trim();
    if (UPI_TRAP_WORDS_RE.test(combinedNote)) {
      findings.push([
        35,
        "UPI payment link asks for payment while claiming a refund, cashback, or prize—UPI links always debit your account.",
      ]);
    }
    const claimHits = `${tn} ${pn}`.match(UPI_OFFICIAL_CLAIM_RE) || [];
    if (pa && pa.includes("@")) {
      const localPart = pa.split("@", 1)[0].toLowerCase();
      if (claimHits.length > 0 && !claimHits.some((c) => localPart.includes(c.toLowerCase()))) {
        findings.push([
          25,
          "UPI payee address (VPA) does not match an official organization or claimed purpose.",
        ]);
      }
    } else if (pa) {
      findings.push([
        25,
        "UPI payee address (VPA) does not match an official organization or claimed purpose.",
      ]);
    }
    return findings;
  }

  function inspectEmailHeaders(message) {
    const matches = [...message.matchAll(EMAIL_HEADER_LINE_RE)];
    if (matches.length < 2) return [];
    const headers = {};
    for (const match of matches) {
      const key = match[1].toLowerCase();
      headers[key] = `${headers[key] || ""} ${match[2]}`.trim();
    }
    const firstDomain = (val) => {
      const m = (val || "").match(EMAIL_DOMAIN_RE);
      return m ? m[1].toLowerCase() : "";
    };
    const fromDomain = firstDomain(headers.from);
    const replyDomain = firstDomain(headers["reply-to"]);
    const returnDomain = firstDomain(headers["return-path"]);
    const authText = `${headers["authentication-results"] || ""} ${headers["received-spf"] || ""}`;
    const authFails = [...authText.matchAll(EMAIL_AUTH_FAIL_RE)].map((m) => `${m[1].toUpperCase()}=${m[2].toLowerCase()}`);

    const fromBase = registrableDomain(fromDomain);
    const replyBase = registrableDomain(replyDomain);
    const returnBase = registrableDomain(returnDomain);

    const findings = [];
    if (fromDomain && replyDomain && fromBase !== replyBase) {
      findings.push([
        30,
        `Email From (${fromDomain}) and Reply-To (${replyDomain}) domains do not match, a common email spoofing tactic.`,
      ]);
    }
    if (fromDomain && returnDomain && fromBase !== returnBase) {
      findings.push([
        20,
        `Email From (${fromDomain}) and Return-Path (${returnDomain}) domains differ, indicating the sender may be spoofed.`,
      ]);
    }
    if (authFails.length > 0) {
      findings.push([
        35,
        `Email authentication headers (SPF/DKIM/DMARC) show verification failure (${authFails.join(", ")}).`,
      ]);
    }
    return findings;
  }

  function extractMessageUrls(message) {
    return (message.match(MESSAGE_URL_RE) || []).map((u) => u.replace(/[.,;:!?)]+$/, ""));
  }

  function messageReasons(message) {
    const findings = [];

    if (ZERO_WIDTH_RE.test(message)) {
      findings.push([20, "Contains invisible zero-width characters, a trick used to bypass text filters."]);
    }
    const normalizedMessage = message.replace(ZERO_WIDTH_GLOBAL_RE, "");
    const lowered = normalizedMessage.toLowerCase();

    const hits = matchSuspiciousWords(lowered);
    if (hits.length > 0) {
      findings.push([
        Math.min(35, 6 * hits.length),
        `The message uses scam-associated language: ${hits.slice(0, 5).join(", ")}.`,
      ]);
    }
    const hasSensitive = SENSITIVE_INFO_RE.test(lowered);
    if (hasSensitive) {
      findings.push([30, "The message asks for sensitive authentication or payment information."]);
    }
    const hasUrgency = URGENCY_RE.test(lowered) || hits.some((w) => w === "blocked" || w === "urgent" || w === "kyc" || w === "limited time");
    if (URGENCY_RE.test(lowered)) {
      findings.push([15, "The message creates urgency, a common social-engineering tactic."]);
    }

    const matchedCategories = new Set();
    for (const [category, weight, pattern, reason] of MESSAGE_SCAM_RULES) {
      if (pattern.test(normalizedMessage)) {
        matchedCategories.add(category);
        findings.push([weight, reason]);
      }
    }

    const upiUris = normalizedMessage.match(UPI_URI_RE) || [];
    const seenUpi = new Set();
    for (const uri of upiUris) {
      const key = uri.toLowerCase();
      if (seenUpi.has(key)) continue;
      seenUpi.add(key);
      findings.push(...inspectUpiIntent(uri, normalizedMessage));
    }

    findings.push(...inspectEmailHeaders(normalizedMessage));

    const rawUrls = extractMessageUrls(normalizedMessage);
    const urls = [];
    const seenUrls = new Set();
    for (const url of rawUrls) {
      const key = url.toLowerCase();
      if (!seenUrls.has(key)) {
        seenUrls.add(key);
        urls.push(url);
      }
    }
    for (const url of urls) {
      findings.push(...urlReasons(url));
    }

    const hasThreat = hasUrgency || matchedCategories.has("digital_arrest");
    const hasAction =
      hasSensitive ||
      urls.length > 0 ||
      upiUris.length > 0 ||
      matchedCategories.has("upi_qr") ||
      matchedCategories.has("apk_challan") ||
      matchedCategories.has("remote_access");
    if (hasThreat && hasAction) {
      findings.push([
        15,
        "Combines urgent pressure or legal threats with a request for sensitive action (OTP, PIN, app install, or link).",
      ]);
    }
    return findings;
  }

  function looksLikeUrlToken(content) {
    if (/\s/.test(content)) return false;
    if (content.toLowerCase().startsWith("upi://")) return false;
    if (!/^(?:[a-zA-Z][a-zA-Z0-9+.-]*:\/\/)?[^\s/]+(?:\/[^\s]*)?$/.test(content)) return false;
    return content.includes("://") || content.includes(".") || content.startsWith("[");
  }

  function scanText(content) {
    const trimmed = String(content || "").trim();
    const looksLikeUrl = looksLikeUrlToken(trimmed);
    const findings = looksLikeUrl ? urlReasons(trimmed) : messageReasons(trimmed);
    const score = Math.min(
      100,
      findings.reduce((acc, [weight]) => acc + weight, 0),
    );
    let level = "Low Risk";
    if (score >= 60) level = "Dangerous";
    else if (score >= 25) level = "Suspicious";
    const reasons =
      findings.length > 0
        ? findings.map(([, reason]) => reason)
        : ["No common phishing indicators were found in the text, though the destination itself is unverified and not guaranteed to be safe."];
    return {
      risk_score: score,
      risk_level: level,
      content_type: looksLikeUrl ? "url" : "message",
      reasons,
    };
  }

  function checkLinkTextMismatch(anchorText, href) {
    const text = String(anchorText || "").trim();
    if (!text || !href) return { mismatch: false };
    const domainMatch = text.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|org|net|co\.in|gov\.in|bank\.in))\b/i);
    if (!domainMatch) return { mismatch: false };
    const visibleDomain = domainMatch[1].toLowerCase();
    let targetHost = "";
    try {
      targetHost = new URL(href).hostname.toLowerCase().replace(/^www\./, "");
    } catch {
      return { mismatch: false };
    }
    const cleanVisible = visibleDomain.replace(/^www\./, "");
    if (!targetHost || targetHost === cleanVisible || targetHost.endsWith(`.${cleanVisible}`)) {
      return { mismatch: false };
    }
    return { mismatch: true, visibleDomain: cleanVisible, targetHost };
  }

  const api = { scanText, checkLinkTextMismatch };
  root.PhishShieldScanner = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
