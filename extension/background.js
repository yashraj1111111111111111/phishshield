importScripts("scanner.js");

const DEFAULT_API_URL = "http://127.0.0.1:8001";
const ALLOW_TTL_MS = 60_000;
const API_TIMEOUT_MS = 5_000;

async function getSettings() {
  const stored = await chrome.storage.local.get({
    enabled: true,
    apiUrl: DEFAULT_API_URL,
    language: "en",
    strictMode: false,
    hoverGuard: true,
    pasteGuard: true,
    tempAllow: {},
  });
  return stored;
}

function buildWarningUrl(targetUrl, sourceUrl = "") {
  const params = new URLSearchParams({ url: targetUrl });
  if (sourceUrl) params.set("from", sourceUrl);
  return chrome.runtime.getURL(`warning.html?${params.toString()}`);
}

async function isTemporarilyAllowed(url) {
  const { tempAllow } = await getSettings();
  const expiresAt = tempAllow[url];
  return typeof expiresAt === "number" && expiresAt > Date.now();
}

async function allowUrlTemporarily(url) {
  const { tempAllow } = await getSettings();
  const now = Date.now();
  const pruned = {};
  for (const [key, exp] of Object.entries(tempAllow)) {
    if (typeof exp === "number" && exp > now) pruned[key] = exp;
  }
  pruned[url] = now + ALLOW_TTL_MS;
  await chrome.storage.local.set({ tempAllow: pruned });
}

async function scanWithBackend(content, languageOverride) {
  const settings = await getSettings();
  const language = languageOverride || settings.language || "en";
  const apiUrl = (settings.apiUrl || DEFAULT_API_URL).replace(/\/+$/, "");
  const localResult = globalThis.PhishShieldScanner.scanText(content);

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), API_TIMEOUT_MS);
  try {
    const response = await fetch(`${apiUrl}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content, language }),
      signal: controller.signal,
    });
    const data = await response.json();
    if (!response.ok) {
      return {
        ...localResult,
        explanation: data.detail || "PhishShield API returned an error; showing local rule check.",
        api_available: false,
      };
    }
    return { ...data, api_available: true };
  } catch (err) {
    const timedOut = err && err.name === "AbortError";
    return {
      ...localResult,
      scan_reference: "LOCAL-ONLY",
      explanation:
        language === "hi"
          ? `स्थानीय जांच के अनुसार यह ${localResult.risk_level === "Low Risk" ? "कम जोखिम (असत्यापित)" : localResult.risk_level} है। API ${timedOut ? "समय सीमा समाप्त हो गई" : "ऑफ़लाइन है"}—स्थानीय नियम दिखाए जा रहे हैं।`
          : `Local browser check rated this ${localResult.risk_level === "Low Risk" ? "Low Risk (Unverified)" : localResult.risk_level}. API ${timedOut ? "timed out" : "is unreachable"}; using local offline rules.`,
      ml_probability: null,
      campaign_detected: false,
      api_available: false,
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (!/^https?:\/\//i.test(details.url)) return;

  const settings = await getSettings();
  if (!settings.enabled) return;
  if (await isTemporarilyAllowed(details.url)) return;

  const localResult = globalThis.PhishShieldScanner.scanText(details.url);
  // Suspicious (25–59): the in-page toast in content.js handles click-triggered
  // navigations. onBeforeNavigate catches address-bar / programmatic navigations
  // that content.js cannot intercept — apply the full block at 60+ only, and
  // soft-block 25–59 by redirecting to warning.html with a ?soft=1 flag so
  // warning.js can render a lighter "proceed easily" variant.
  const hardBlockThreshold = settings.strictMode ? 40 : 60;
  if (localResult.risk_score >= hardBlockThreshold) {
    await chrome.tabs.update(details.tabId, { url: buildWarningUrl(details.url) });
  } else if (localResult.risk_score >= 25) {
    await chrome.tabs.update(details.tabId, {
      url: buildWarningUrl(details.url) + "&soft=1",
    });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "OPEN_WARNING") {
    const warningUrl = buildWarningUrl(message.url, sender.tab?.url || "");
    if (message.newTab || !sender.tab?.id) {
      chrome.tabs.create({ url: warningUrl });
    } else {
      chrome.tabs.update(sender.tab.id, { url: warningUrl });
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "ALLOW_URL_ONCE") {
    allowUrlTemporarily(message.url).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === "SCAN_WITH_API") {
    scanWithBackend(message.content, message.language).then(sendResponse);
    return true;
  }

  return false;
});
