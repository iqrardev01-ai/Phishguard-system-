// background.js – Λ S H U I Q R Λ — DarkNet Shield v4.4

const API_ENDPOINT = "http://localhost:5000/analyze";
const CROSS_DOMAIN_API = "http://localhost:5000/cross-domain/analyze";

const HARD_WHITELIST = [
  "google.com", "gmail.com", "googleusercontent.com", "accounts.google.com", "drive.google.com", "docs.google.com",
  "youtube.com", "youtu.be", "youtube-nocookie.com",
  "microsoft.com", "live.com", "outlook.com", "office.com", "office365.com", "microsoftonline.com", "bing.com", "azure.com",
  "apple.com", "icloud.com",
  "facebook.com", "instagram.com", "whatsapp.com", "messenger.com", "twitter.com", "x.com", "threads.net",
  "github.com", "github.io", "stackoverflow.com", "stackexchange.com", "openai.com", "chatgpt.com", "anthropic.com",
  "cloudflare.com", "amazon.com", "aws.amazon.com",
  "wikipedia.org", "wikimedia.org", "wikidata.org",
  "bbc.com", "bbc.co.uk", "cnn.com", "reuters.com", "nytimes.com",
  "paypal.com", "stripe.com", "visa.com", "mastercard.com",
  "npmjs.com", "pypi.org", "nodejs.org", "python.org",
  "linkedin.com", "reddit.com", "discord.com", "netflix.com", "spotify.com", "twitch.tv", "tiktok.com", "pinterest.com"
];

const STORAGE_KEYS = {
  PROTECTION_ENABLED: "dns_protection_enabled",
  LAST_SCAN: "dns_last_scan",
  CROSS_DOMAIN_STATS: "dns_cross_domain_stats",
  /** Full Explainable-AI payload for block/suspicious/safe interstitial pages */
  LAST_BLOCK_CONTEXT: "dns_last_block_context"
};

const navigationState = new Map();
const allowOnce = new Set();
const tabState = new Map(); // tabId -> { currentDomain, currentUrl, redirectCount, redirectDomains:Set, referrerDomain }
const redirectByRequest = new Map(); // requestId -> { count, domains:Set, tabId }

function normalizeUrl(url) {
  try {
    const u = new URL(url);
    u.hash = "";
    u.search = "";
    return u.toString();
  } catch {
    return url;
  }
}

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isExtensionUrl(url) {
  return url.startsWith(chrome.runtime.getURL(""));
}

function isHardWhitelisted(urlOrHost) {
  try {
    const host = urlOrHost.includes("://") ? new URL(urlOrHost).hostname.toLowerCase() : urlOrHost.toLowerCase();
    return HARD_WHITELIST.some((domain) => host === domain || host.endsWith("." + domain));
  } catch {
    return false;
  }
}

function getVerdictPage(verdict) {
  switch (verdict) {
    case "safe":
      return chrome.runtime.getURL("block/safe.html");
    case "suspicious":
      return chrome.runtime.getURL("block/suspicious.html");
    case "phishing":
    default:
      return chrome.runtime.getURL("block/phishing.html");
  }
}

async function getProtectionEnabled() {
  const data = await chrome.storage.sync.get(STORAGE_KEYS.PROTECTION_ENABLED);
  if (typeof data[STORAGE_KEYS.PROTECTION_ENABLED] === "boolean") return data[STORAGE_KEYS.PROTECTION_ENABLED];
  await chrome.storage.sync.set({ [STORAGE_KEYS.PROTECTION_ENABLED]: true });
  return true;
}

async function setProtectionEnabled(value) {
  await chrome.storage.sync.set({ [STORAGE_KEYS.PROTECTION_ENABLED]: !!value });
}

async function saveLastScan(tabId, url, verdict, score, reason, source, explanation = null, layers = null) {
  const payload = { tabId, url, verdict, score, reason, source, explanation, layers, timestamp: Date.now() };
  await chrome.storage.local.set({ [STORAGE_KEYS.LAST_SCAN]: payload });
}

/** Persist XAI + layers so block/*.html can show “why” (query string is too small for full JSON). */
async function persistBlockContext(blockedUrl, verdict, score, source, reason, explanation, layers) {
  await chrome.storage.local.set({
    [STORAGE_KEYS.LAST_BLOCK_CONTEXT]: {
      blockedUrl,
      verdict,
      score,
      source,
      reason,
      explanation: explanation || null,
      layers: layers || null,
      ts: Date.now()
    }
  });
}

async function getLastScan() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.LAST_SCAN);
  return data[STORAGE_KEYS.LAST_SCAN] || null;
}

async function getCrossDomainStats() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.CROSS_DOMAIN_STATS);
  return (
    data[STORAGE_KEYS.CROSS_DOMAIN_STATS] || {
      totalEvents: 0,
      suspiciousEvents: 0,
      phishingEvents: 0,
      blockedAttempts: 0,
      maxRedirectChain: 0,
      lastBlockedUrl: "",
      lastUpdated: 0
    }
  );
}

async function updateCrossDomainStats(result, payload, blocked) {
  const stats = await getCrossDomainStats();
  stats.totalEvents += 1;
  if (result.label === "suspicious") stats.suspiciousEvents += 1;
  if (result.label === "phishing") stats.phishingEvents += 1;
  if (blocked) {
    stats.blockedAttempts += 1;
    stats.lastBlockedUrl = payload.request_url || payload.url || "";
  }
  const chain = Number(payload.redirect_count || 0);
  if (chain > stats.maxRedirectChain) stats.maxRedirectChain = chain;
  stats.lastUpdated = Date.now();
  await chrome.storage.local.set({ [STORAGE_KEYS.CROSS_DOMAIN_STATS]: stats });
}

async function scanUrlWithAPI(url) {
  if (isHardWhitelisted(url)) {
    return {
      verdict: "safe",
      score: 1.0,
      reason: "Trusted whitelisted domain (Google/YouTube/etc.)",
      source: "whitelist",
      explanation: { confidence: "high", top_reasons: ["Hard whitelist matched trusted domain."] },
      layers: { url_model: 0, reputation: 0, content: 0 }
    };
  }

  try {
    const res = await fetch(API_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    if (!res.ok) throw new Error("API status: " + res.status);
    const data = await res.json();
    const rawLabel = data.label || "legit";
    const verdict = rawLabel === "phishing" ? "phishing" : rawLabel === "suspicious" ? "suspicious" : "safe";
    return {
      verdict,
      score: typeof data.final_score === "number" ? data.final_score : 0.0,
      reason: data.category || "Scanned by PhishGuard AI",
      source: "api",
      explanation: data.explanation || null,
      layers: data.layers || null
    };
  } catch (err) {
    console.warn("[DarkNet Shield] API error:", err);
    return {
      verdict: "safe",
      score: 0.0,
      reason: "Backend offline — scan skipped.",
      source: "offline",
      explanation: { confidence: "low", top_reasons: ["Backend API not reachable, scan skipped."] },
      layers: null
    };
  }
}

function getOrCreateTabState(tabId) {
  if (!tabState.has(tabId)) {
    tabState.set(tabId, {
      currentDomain: "",
      currentUrl: "",
      redirectCount: 0,
      redirectDomains: new Set(),
      referrerDomain: ""
    });
  }
  return tabState.get(tabId);
}

async function evaluateCrossDomain(event, tabId, source = "cross_domain") {
  const enabled = await getProtectionEnabled();
  if (!enabled) return;

  const state = getOrCreateTabState(tabId);
  const currentDomain = (event.current_domain || state.currentDomain || "").toLowerCase();
  const targetDomain = (event.target_domain || hostOf(event.request_url || event.url || "") || "").toLowerCase();
  const referrerDomain = (event.referrer_domain || state.referrerDomain || "").toLowerCase();

  if (!targetDomain || targetDomain.startsWith("chrome")) return;

  const trustedToUnknown = isHardWhitelisted(currentDomain) && !isHardWhitelisted(targetDomain);
  const payload = {
    event_type: event.event_type || "request",
    url: event.url || state.currentUrl || "",
    request_url: event.request_url || "",
    request_path: event.request_path || "",
    current_domain: currentDomain,
    target_domain: targetDomain,
    referrer_domain: referrerDomain,
    redirect_count: event.redirect_count ?? state.redirectCount ?? 0,
    unique_redirect_domains: event.unique_redirect_domains ?? state.redirectDomains.size ?? 0,
    trusted_to_unknown: event.trusted_to_unknown ?? trustedToUnknown,
    sensitive_form_cross_domain: !!event.sensitive_form_cross_domain,
    hidden_iframe_count: event.hidden_iframe_count || 0,
    hidden_script_external: !!event.hidden_script_external,
    suspicious_keyword_hits: event.suspicious_keyword_hits || 0,
    domain_age_days: typeof event.domain_age_days === "number" ? event.domain_age_days : -1
  };

  try {
    const res = await fetch(CROSS_DOMAIN_API, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!res.ok) return;
    const data = await res.json();
    const label = data.label || "safe";
    const verdict = label === "phishing" ? "phishing" : label === "suspicious" ? "suspicious" : "safe";
    const risk = typeof data.risk_score === "number" ? data.risk_score : 0;

    // Do NOT overwrite LAST_SCAN on every "safe" cross-domain check — that was wiping
    // Explainable AI + layer scores from the main /analyze scan (popup looked "broken").
    if (verdict !== "safe") {
      await saveLastScan(
        tabId,
        payload.request_url || payload.url,
        verdict,
        risk,
        (data.reasons || []).join(" | ") || "Cross-domain monitor",
        source,
        {
          confidence: risk >= 0.75 ? "high" : risk >= 0.45 ? "medium" : "low",
          top_reasons: data.reasons || [],
          cross_domain_signals: data.signals || {},
          cross_domain_probabilities: data.probabilities || {}
        },
        null
      );
    }

    let blocked = false;
    if (verdict === "phishing" && event.block_navigation && !isExtensionUrl(payload.request_url || "")) {
      const blockUrl = payload.request_url || payload.url;
      await persistBlockContext(
        blockUrl,
        "phishing",
        risk,
        "cross-domain",
        (data.reasons || []).join(" | ") || "Cross-domain monitor",
        {
          confidence: risk >= 0.75 ? "high" : risk >= 0.45 ? "medium" : "low",
          top_reasons: data.reasons || [],
          cross_domain_signals: data.signals || {},
          cross_domain_probabilities: data.probabilities || {}
        },
        null
      );
      const blockBase = getVerdictPage("phishing");
      const finalBlockUrl =
        blockBase +
        `?url=${encodeURIComponent(blockUrl)}&score=${encodeURIComponent(risk)}&source=cross-domain`;
      await chrome.tabs.update(tabId, { url: finalBlockUrl });
      blocked = true;
    }
    await updateCrossDomainStats(data, payload, blocked);
  } catch (err) {
    console.warn("[DarkNet Shield] cross-domain API error:", err);
  }
}

async function handleNavigation(tabId, url, triggerSource = "auto") {
  if (!url || url.startsWith("chrome://") || url.startsWith("about:")) return;
  const enabled = await getProtectionEnabled();
  if (!enabled || isExtensionUrl(url)) return;

  const normalized = normalizeUrl(url);
  if (allowOnce.has(normalized)) {
    allowOnce.delete(normalized);
    return;
  }

  const now = Date.now();
  const prev = navigationState.get(tabId);
  if (prev && prev.lastUrl === normalized && now - prev.lastTime < 2000) return;
  navigationState.set(tabId, { lastUrl: normalized, lastTime: now });

  const state = getOrCreateTabState(tabId);
  state.currentUrl = url;
  state.currentDomain = hostOf(url);

  const result = await scanUrlWithAPI(url);
  const { verdict, score, reason, source, explanation, layers } = result;
  await saveLastScan(tabId, url, verdict, score, reason, source, explanation, layers);

  navigationState.set(tabId, { lastUrl: normalized, lastTime: now, lastVerdict: verdict });
  if (verdict === "safe") return;

  await persistBlockContext(url, verdict, score, source, reason, explanation, layers);

  const blockBase = getVerdictPage(verdict);
  const finalBlockUrl =
    blockBase +
    `?url=${encodeURIComponent(url)}&score=${encodeURIComponent(score)}&source=${encodeURIComponent(source)}`;

  try {
    await chrome.tabs.update(tabId, { url: finalBlockUrl });
  } catch (err) {
    console.warn("[DarkNet Shield] redirect failed:", err);
  }
}

// Navigation scanner (existing)
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await handleNavigation(details.tabId, details.url, "auto");
});

// Track committed navigation for referrer/domain context.
chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const state = getOrCreateTabState(details.tabId);
  state.referrerDomain = state.currentDomain || "";
  state.currentUrl = details.url;
  state.currentDomain = hostOf(details.url);
  state.redirectCount = 0;
  state.redirectDomains = new Set([state.currentDomain].filter(Boolean));
});

// Detect redirect chains using webRequest.
chrome.webRequest.onBeforeRedirect.addListener(
  async (details) => {
    if (details.tabId < 0) return;
    const st = getOrCreateTabState(details.tabId);
    let req = redirectByRequest.get(details.requestId);
    if (!req) {
      req = { count: 0, domains: new Set(), tabId: details.tabId };
      redirectByRequest.set(details.requestId, req);
    }
    req.count += 1;
    const redirectDomain = hostOf(details.redirectUrl || "");
    if (redirectDomain) req.domains.add(redirectDomain);
    st.redirectCount = Math.max(st.redirectCount, req.count);
    st.redirectDomains = req.domains;

    await evaluateCrossDomain(
      {
        event_type: "redirect",
        url: details.url,
        request_url: details.redirectUrl,
        current_domain: hostOf(details.url),
        target_domain: redirectDomain,
        referrer_domain: st.referrerDomain || "",
        redirect_count: req.count,
        unique_redirect_domains: req.domains.size,
        suspicious_keyword_hits: 0,
        block_navigation: req.count >= 4
      },
      details.tabId,
      "redirect_monitor"
    );
  },
  { urls: ["<all_urls>"] }
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    redirectByRequest.delete(details.requestId);
  },
  { urls: ["<all_urls>"] }
);

// Observe background-level cross-domain requests.
chrome.webRequest.onBeforeRequest.addListener(
  async (details) => {
    if (details.tabId < 0) return;
    const st = getOrCreateTabState(details.tabId);
    const from = st.currentDomain || "";
    const to = hostOf(details.url);
    if (!from || !to || from === to) return;
    await evaluateCrossDomain(
      {
        event_type: details.type || "request",
        url: st.currentUrl,
        request_url: details.url,
        current_domain: from,
        target_domain: to,
        referrer_domain: st.referrerDomain || "",
        redirect_count: st.redirectCount || 0,
        unique_redirect_domains: st.redirectDomains.size || 0,
        suspicious_keyword_hits: 0,
        block_navigation: false
      },
      details.tabId,
      "network_monitor"
    );
  },
  { urls: ["<all_urls>"] }
);

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    const tabId = sender.tab ? sender.tab.id : null;

    switch (message.type) {
      case "SCAN_CURRENT_TAB": {
        if (!tabId) return sendResponse({ ok: false, error: "No tab" });
        chrome.tabs.get(tabId, async (tab) => {
          if (!tab || !tab.url) return sendResponse({ ok: false, error: "Tab has no URL" });
          await handleNavigation(tabId, tab.url, "manual");
          const last = await getLastScan();
          sendResponse({ ok: true, lastScan: last });
        });
        break;
      }

      case "CROSS_DOMAIN_EVENT": {
        if (!tabId || !message.payload) return sendResponse({ ok: false });
        await evaluateCrossDomain(message.payload, tabId, "dom_monitor");
        sendResponse({ ok: true });
        break;
      }

      case "GET_LAST_SCAN": {
        const last = await getLastScan();
        sendResponse({ ok: true, lastScan: last });
        break;
      }

      case "GET_CROSS_DOMAIN_STATS": {
        const stats = await getCrossDomainStats();
        sendResponse({ ok: true, stats });
        break;
      }

      case "GET_PROTECTION_STATE": {
        const enabled = await getProtectionEnabled();
        sendResponse({ ok: true, enabled });
        break;
      }

      case "SET_PROTECTION_STATE": {
        await setProtectionEnabled(!!message.enabled);
        sendResponse({ ok: true });
        break;
      }

      case "CONTINUE_ANYWAY": {
        if (!tabId || !message.url) return sendResponse({ ok: false, error: "Missing tab/url" });
        const normalized = normalizeUrl(message.url);
        allowOnce.add(normalized);
        try {
          await chrome.tabs.update(tabId, { url: message.url });
          sendResponse({ ok: true });
        } catch (err) {
          sendResponse({ ok: false, error: String(err) });
        }
        break;
      }

      case "GO_BACK": {
        if (!tabId) return sendResponse({ ok: false, error: "Missing tabId" });
        chrome.tabs.goBack ? chrome.tabs.goBack(tabId) : chrome.tabs.update(tabId, { url: "about:blank" });
        sendResponse({ ok: true });
        break;
      }

      default:
        break;
    }
  })();
  return true;
});
