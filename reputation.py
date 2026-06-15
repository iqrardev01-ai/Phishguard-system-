# backend/reputation.py — Reputation Engine v3 (Enterprise Grade)

import datetime
import requests
import tldextract
import whois
import json
from functools import lru_cache

from config import REQUEST_TIMEOUT

# -----------------------------------------------------------
# 1) SAFE WHITELISTS (BANKS + GOV + TECH GIANTS + PAYMENT)
# -----------------------------------------------------------

TECH_WHITELIST = [
    "google.com", "youtube.com", "gmail.com", "facebook.com", "microsoft.com",
    "apple.com", "github.com", "amazon.com", "cloudflare.com", "linkedin.com",
    "twitter.com", "x.com", "wikipedia.org", "netflix.com", "spotify.com"
]

BANK_WHITELIST = [
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citibank.com",
    "hsbc.com", "barclays.com", "paypal.com", "standardchartered.com",
    "visa.com", "mastercard.com", "americanexpress.com"
]

GOV_WHITELIST = [
    "gov.pk", "gov.uk", "gov.in", "gov.au", "gov.us",
    "irs.gov", "nih.gov", "nasa.gov"
]

SAFE_DOMAINS = list(set(TECH_WHITELIST + BANK_WHITELIST + GOV_WHITELIST))


# -----------------------------------------------------------
# 2) DOMAIN CATEGORY DETECTION
# -----------------------------------------------------------

CATEGORY_KEYWORDS = {
    "banking": ["bank", "finance", "secure", "credit", "loan", "money"],
    "shopping": ["shop", "store", "cart", "buy", "sale"],
    "social": ["facebook", "instagram", "tiktok", "snapchat"],
    "streaming": ["netflix", "spotify", "primevideo", "disney"],
    "email": ["mail", "gmail", "yahoo"],
    "tech": ["github", "cloud", "google", "microsoft"],
}

def detect_category(domain: str) -> str:
    domain_lower = domain.lower()
    for category, keywords in CATEGORY_KEYWORDS.items():
        if any(k in domain_lower for k in keywords):
            return category
    return "unknown"


# -----------------------------------------------------------
# 3) URLHaus Blacklist — JSON Mode (Fast + Accurate)
# -----------------------------------------------------------

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/host/"


@lru_cache(maxsize=5000)  
def blacklist_flag(domain: str) -> int:
    """Returns 1 if domain is blacklisted, else 0."""
    try:
        response = requests.post(
            URLHAUS_API,
            data={"host": domain},
            timeout=REQUEST_TIMEOUT
        )
        data = json.loads(response.text)

        if data.get("query_status") == "ok" and data.get("host_status") == "listed":
            return 1

        return 0
    except:
        return 0


# -----------------------------------------------------------
# 4) OpenPhish Feed — Full URL blacklist (free, no API key needed)
# -----------------------------------------------------------

import time as _time

_OPENPHISH_URL   = "https://openphish.com/feed.txt"
_openphish_cache = set()
_openphish_ts    = 0.0
_OPENPHISH_TTL   = 3600  # refresh every 1 hour

def _refresh_openphish():
    global _openphish_cache, _openphish_ts
    try:
        resp = requests.get(_OPENPHISH_URL, timeout=10)
        if resp.ok:
            lines = {line.strip().rstrip('/').lower() for line in resp.text.splitlines() if line.startswith('http')}
            _openphish_cache = lines
            _openphish_ts = _time.time()
    except Exception:
        pass  # keep old cache on error

def openphish_check(url: str) -> bool:
    """Returns True if URL appears in OpenPhish feed."""
    global _openphish_ts
    if _time.time() - _openphish_ts > _OPENPHISH_TTL:
        _refresh_openphish()
    normalized = url.strip().rstrip('/').lower()
    return normalized in _openphish_cache

# Pre-load on import
_refresh_openphish()


# -----------------------------------------------------------
# 5) Main Function — Reputation Risk Scoring
# -----------------------------------------------------------

def extract_domain(url: str) -> str:
    ext = tldextract.extract(url)
    return ext.registered_domain or ""


def reputation_score(url: str) -> float:
    """
    Reputation risk based on URLHaus blacklist + OpenPhish feed + category.
    Domain age removed — it's unreliable and causes false positives for new legit sites.
    """
    domain = extract_domain(url)

    # 1) WHITELIST - trusted domains always get 0
    if domain in SAFE_DOMAINS:
        return 0.0

    # 2) URLHAUS BLACKLIST — domain-level check
    bl = blacklist_flag(domain)
    if bl == 1:
        return 1.0   # confirmed malware/phishing domain

    # 3) OPENPHISH FEED — full URL-level check (catches specific phishing pages)
    if openphish_check(url):
        return 1.0   # URL confirmed in OpenPhish feed

    # 4) CATEGORY BIAS (minor adjustment)
    category = detect_category(domain)
    if category in ["tech", "banking", "email", "streaming"]:
        return 0.0   # known-safe category type

    # 5) Not blacklisted, not whitelisted — neutral
    return 0.0


def reputation_score_explain(url: str) -> dict:
    """
    Return explainable reputation analysis:
      {
        "score": float,
        "signals": {...},
        "reasons": [str, ...]
      }
    """
    domain = extract_domain(url)
    reasons = []

    if domain in SAFE_DOMAINS:
        reasons.append(f"Domain is in trusted whitelist: {domain}")
        return {
            "score": 0.0,
            "signals": {
                "domain": domain,
                "is_whitelisted": True,
                "urlhaus_listed": False,
                "openphish_match": False,
                "category": detect_category(domain),
            },
            "reasons": reasons,
        }

    bl = blacklist_flag(domain)
    if bl == 1:
        reasons.append("Domain is listed in URLHaus blacklist.")
        return {
            "score": 1.0,
            "signals": {
                "domain": domain,
                "is_whitelisted": False,
                "urlhaus_listed": True,
                "openphish_match": False,
                "category": detect_category(domain),
            },
            "reasons": reasons,
        }

    op = openphish_check(url)
    if op:
        reasons.append("URL matches OpenPhish live feed.")
        return {
            "score": 1.0,
            "signals": {
                "domain": domain,
                "is_whitelisted": False,
                "urlhaus_listed": False,
                "openphish_match": True,
                "category": detect_category(domain),
            },
            "reasons": reasons,
        }

    category = detect_category(domain)
    reasons.append("No blacklist match found in URLHaus/OpenPhish.")
    if category in ["tech", "banking", "email", "streaming"]:
        reasons.append(f"Domain category appears common/benign: {category}")
    else:
        reasons.append(f"Domain category: {category}")

    return {
        "score": 0.0,
        "signals": {
            "domain": domain,
            "is_whitelisted": False,
            "urlhaus_listed": False,
            "openphish_match": False,
            "category": category,
        },
        "reasons": reasons,
    }

