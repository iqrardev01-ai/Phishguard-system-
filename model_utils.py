# backend/model_utils.py
import re
import math
import numpy as np
import tldextract
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "bank", "paypal",
    "apple", "google", "confirm", "account", "password",
    "security", "support", "billing", "invoice", "free", "prize",
    "winner", "gift", "wallet", "unlock", "restore", "limited",
    "suspend", "suspended"
]

SPECIAL_CHARS = ['@', '?', '-', '=', '_', '&', '%', '.', '/', '#', '~']

def has_ip_address(netloc: str) -> int:
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    return int(bool(re.match(ip_pattern, netloc)))

def count_digits(s: str) -> int:
    return sum(c.isdigit() for c in s)

def count_letters(s: str) -> int:
    return sum(c.isalpha() for c in s)

def count_special_chars(s: str) -> int:
    return sum(c in ''.join(SPECIAL_CHARS) for c in s)

def count_suspicious_words(s: str) -> int:
    s_lower = s.lower()
    return sum(1 for w in SUSPICIOUS_WORDS if w in s_lower)

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(s)
    entropy = 0.0
    for c in freq.values():
        p = c / length
        entropy -= p * math.log2(p)
    return entropy

def extract_url_features(url: str) -> np.ndarray:
    try:
        parsed = urlparse(url)
    except Exception:
        parsed = urlparse("")

    full = url.strip()
    netloc = parsed.netloc or ""
    path = parsed.path or ""
    query = parsed.query or ""

    ext = tldextract.extract(url)
    domain = ext.domain or ""
    suffix = ext.suffix or ""
    subdomain = ext.subdomain or ""

    url_length = len(full)
    hostname_length = len(netloc)
    path_length = len(path)
    query_length = len(query)

    digit_count = count_digits(full)
    letter_count = count_letters(full)
    special_count = count_special_chars(full)

    num_subdomains = 0
    if subdomain:
        num_subdomains = len(subdomain.split("."))

    uses_https = int(parsed.scheme.lower() == "https")
    https_in_domain = int("https" in netloc.lower())

    has_ip = has_ip_address(netloc.split(":")[0])

    suspicious_count = count_suspicious_words(full)

    tld_len = len(suffix)
    tld_is_weird = int(suffix.lower() in [
        "xyz", "top", "click", "link", "club", "info", "live", "work", "fit", "loan", "win"
    ])

    digit_ratio = digit_count / url_length if url_length > 0 else 0
    special_ratio = special_count / url_length if url_length > 0 else 0

    entropy_val = shannon_entropy(full)

    features = np.array([
        url_length,
        hostname_length,
        path_length,
        query_length,
        digit_count,
        letter_count,
        special_count,
        num_subdomains,
        uses_https,
        https_in_domain,
        has_ip,
        suspicious_count,
        tld_len,
        tld_is_weird,
        digit_ratio,
        special_ratio,
        entropy_val,
    ], dtype=float)

    return features

def build_feature_matrix(urls):
    feats = [extract_url_features(u) for u in urls]
    return np.vstack(feats)
