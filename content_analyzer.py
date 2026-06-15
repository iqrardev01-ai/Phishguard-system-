# backend/content_analyzer.py
# Content Analyzer — PRIMARY phishing signal (50% weight)
# Analyzes actual webpage HTML for real phishing indicators

import re
from urllib.parse import urlparse
import requests
from config import REQUEST_TIMEOUT

# ── PHISHING KEYWORDS ────────────────────────────────────────
# These are phrases that appear ONLY on real phishing pages, not normal sites
PHISHING_KEYWORDS = [
    # Account threats
    "verify your account",
    "confirm your account",
    "your account has been locked",
    "your account will be suspended",
    "account suspended",
    "temporary suspension",
    "account deactivated",
    "account terminated",
    "unusual activity detected",
    "suspicious activity",

    # Action pressure
    "click here to verify",
    "click here to confirm",
    "validate your account",
    "update your information",
    "update your billing",
    "confirm your identity",
    "confirm your payment",
    "log in to continue",
    "sign in to restore",

    # Urgency signals
    "your access has been limited",
    "within 24 hours",
    "within 48 hours",
    "failure to verify",
    "immediately verify",
    "action required",
    "immediate action required",
    "your account will be closed",

    # Credential harvesting
    "enter your social security",
    "enter your ssn",
    "enter your credit card",
    "enter your bank details",
    "enter your pin",
    "enter your password to verify",
]

# Brand names that should NOT appear on login pages of other sites
BRAND_MISUSE_HINTS = [
    "paypal", "bank of america", "wells fargo", "chase bank",
    "hsbc", "citibank", "barclays",
    "amazon", "microsoft outlook", "apple id",
    "netflix", "instagram", "facebook login",
    "government of", "irs", "tax refund"
]


def fetch_html(url: str) -> str:
    try:
        headers = {"User-Agent": "Mozilla/5.0 (PhishGuard Scanner)"}
        resp = requests.get(url, timeout=REQUEST_TIMEOUT, verify=True, headers=headers, allow_redirects=True)
        if not resp.ok:
            return ""
        return resp.text[:300000]
    except Exception:
        return ""


def keyword_score(html: str, keywords: list) -> float:
    """Score based on how many phishing keywords appear in the page."""
    html_lower = html.lower()
    count = sum(1 for k in keywords if k in html_lower)
    if count == 0:
        return 0.0
    if count == 1:
        return 0.4
    if count == 2:
        return 0.7
    if count >= 3:
        return 0.9
    return 0.0


def password_form_score(html: str) -> float:
    """
    Password form alone is NOT suspicious (every real site has login).
    Only flag if combined with keyword or brand misuse — see content_risk_score().
    """
    html_lower = html.lower()
    if "<form" in html_lower and ('type="password"' in html_lower or "type='password'" in html_lower):
        return 0.9
    return 0.0


def iframe_score(html: str) -> float:
    """Only flag large numbers of hidden iframes — normal sites use a few."""
    frames = len(re.findall(r"<iframe", html, flags=re.IGNORECASE))
    if frames == 0:
        return 0.0
    if frames <= 5:
        return 0.0  # ignore small iframe counts entirely
    return 0.5


def mixed_content_score(url: str, html: str) -> float:
    """HTTPS page serving login forms or scripts over HTTP (a serious red flag)."""
    if not url.lower().startswith("https"):
        return 0.0
    html_lower = html.lower()
    # Only flag if forms or scripts have insecure src/action
    if ('src="http://' in html_lower or "src='http://" in html_lower or
            'action="http://' in html_lower or "action='http://" in html_lower):
        return 0.6
    return 0.0


def matched_keywords(html: str, keywords: list, max_items: int = 5) -> list:
    """Return unique keyword matches found in HTML."""
    html_lower = html.lower()
    found = [k for k in keywords if k in html_lower]
    # keep order stable + remove duplicates
    unique = list(dict.fromkeys(found))
    return unique[:max_items]


def content_risk_score(url: str) -> float:
    """
    PRIMARY scoring function — returns 0-1 risk based on HTML analysis.

    Decision logic:
      - If phishing keywords present  → high risk immediately
      - If brand misuse + login form  → high risk (credential harvesting)
      - If login form alone           → SAFE (normal site behavior)
      - If no content loaded          → small risk (0.1) just to be safe
    """
    html = fetch_html(url)
    if not html:
        return 0.1  # can't analyze: assume safe, tiny risk

    k_score = keyword_score(html, PHISHING_KEYWORDS)
    f_score = password_form_score(html)
    i_score = iframe_score(html)
    m_score = mixed_content_score(url, html)

    # Brand misuse only matters when there's ALSO a password form
    b_score = 0.0
    if f_score > 0:
        b_score = keyword_score(html, BRAND_MISUSE_HINTS)

    # KEY RULE: Password form alone = SAFE (every site has login pages)
    if k_score == 0.0 and b_score == 0.0:
        f_score = 0.0

    combined = (
        0.50 * k_score +  # phishing keywords are the #1 signal
        0.30 * f_score +  # password form + brand misuse is credential harvesting
        0.10 * b_score +
        0.05 * i_score +
        0.05 * m_score
    )
    return min(max(combined, 0.0), 1.0)


def content_risk_explain(url: str) -> dict:
    """
    Return explainable content analysis:
      {
        "score": float,
        "signals": {...},
        "reasons": [str, ...]
      }
    """
    html = fetch_html(url)
    if not html:
        return {
            "score": 0.1,
            "signals": {
                "keyword_score": 0.0,
                "password_form_score": 0.0,
                "brand_misuse_score": 0.0,
                "iframe_score": 0.0,
                "mixed_content_score": 0.0,
                "matched_phishing_keywords": [],
                "matched_brand_hints": [],
                "has_password_form": False,
            },
            "reasons": ["Content unavailable (timeout/unreachable); using low fallback risk."],
        }

    k_score = keyword_score(html, PHISHING_KEYWORDS)
    f_score = password_form_score(html)
    i_score = iframe_score(html)
    m_score = mixed_content_score(url, html)

    phish_hits = matched_keywords(html, PHISHING_KEYWORDS)
    brand_hits = matched_keywords(html, BRAND_MISUSE_HINTS)

    b_score = 0.0
    if f_score > 0:
        b_score = keyword_score(html, BRAND_MISUSE_HINTS)

    if k_score == 0.0 and b_score == 0.0:
        f_score = 0.0

    combined = (
        0.50 * k_score +
        0.30 * f_score +
        0.10 * b_score +
        0.05 * i_score +
        0.05 * m_score
    )
    score = min(max(combined, 0.0), 1.0)

    reasons = []
    if phish_hits:
        reasons.append(f"Phishing phrases found: {', '.join(phish_hits)}")
    if f_score > 0:
        reasons.append("Password form found with suspicious context.")
    if brand_hits and b_score > 0:
        reasons.append(f"Potential brand impersonation hints: {', '.join(brand_hits)}")
    if i_score > 0:
        reasons.append("Multiple iframe tags detected.")
    if m_score > 0:
        reasons.append("HTTPS page references insecure HTTP resources/forms.")
    if not reasons:
        reasons.append("No strong phishing content indicators found.")

    return {
        "score": score,
        "signals": {
            "keyword_score": k_score,
            "password_form_score": f_score,
            "brand_misuse_score": b_score,
            "iframe_score": i_score,
            "mixed_content_score": m_score,
            "matched_phishing_keywords": phish_hits,
            "matched_brand_hints": brand_hits,
            "has_password_form": password_form_score(html) > 0,
        },
        "reasons": reasons,
    }
