import json
import os
import time
from difflib import SequenceMatcher
from functools import lru_cache
from urllib.parse import urlparse

import numpy as np
import tldextract
import whois
from sklearn.ensemble import RandomForestClassifier


SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "password",
    "bank",
    "wallet",
    "payment",
    "invoice",
    "confirm",
    "suspend",
]

_MODEL = None


def _root_domain(url_or_domain: str) -> str:
    if not url_or_domain:
        return ""
    host = url_or_domain
    if "://" in url_or_domain:
        host = urlparse(url_or_domain).netloc
    host = host.split(":")[0].lower().strip()
    ext = tldextract.extract(host)
    if not ext.domain:
        return host
    return f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain


def _domain_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, _root_domain(a), _root_domain(b)).ratio()


@lru_cache(maxsize=4096)
def _domain_age_days(domain: str) -> int:
    """
    Return approximate domain age in days.
    Returns -1 if unavailable (optional feature).
    """
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0] if created else None
        if not created:
            return -1
        return max((time.time() - created.timestamp()) // 86400, 0)
    except Exception:
        return -1


def _keyword_hits(text: str) -> int:
    txt = (text or "").lower()
    return sum(1 for w in SUSPICIOUS_WORDS if w in txt)


def _feature_vector(payload: dict) -> tuple[np.ndarray, dict]:
    current_domain = _root_domain(payload.get("current_domain", ""))
    target_domain = _root_domain(payload.get("target_domain", ""))
    referrer_domain = _root_domain(payload.get("referrer_domain", ""))

    redirects = int(payload.get("redirect_count", 0) or 0)
    unique_redirect_domains = int(payload.get("unique_redirect_domains", 0) or 0)
    domain_mismatch = int(current_domain and target_domain and current_domain != target_domain)
    referrer_mismatch = int(referrer_domain and current_domain and referrer_domain != current_domain)
    trusted_to_unknown = int(bool(payload.get("trusted_to_unknown", False)))
    hidden_iframe_count = int(payload.get("hidden_iframe_count", 0) or 0)
    hidden_script_external = int(bool(payload.get("hidden_script_external", False)))
    sensitive_form_cross_domain = int(bool(payload.get("sensitive_form_cross_domain", False)))
    suspicious_hits = int(payload.get("suspicious_keyword_hits", 0) or 0)
    if suspicious_hits <= 0:
        suspicious_hits = _keyword_hits(payload.get("url", "") + " " + payload.get("request_path", ""))
    similarity = _domain_similarity(current_domain, target_domain)

    age_days = int(payload.get("domain_age_days", -1) or -1)
    if age_days < 0 and target_domain:
        age_days = int(_domain_age_days(target_domain))
    age_bucket = 0
    if age_days >= 0:
        if age_days < 30:
            age_bucket = 2
        elif age_days < 180:
            age_bucket = 1

    vec = np.array(
        [
            redirects,
            unique_redirect_domains,
            domain_mismatch,
            referrer_mismatch,
            trusted_to_unknown,
            hidden_iframe_count,
            hidden_script_external,
            sensitive_form_cross_domain,
            suspicious_hits,
            similarity,
            age_bucket,
        ],
        dtype=float,
    )

    signal_map = {
        "current_domain": current_domain,
        "target_domain": target_domain,
        "referrer_domain": referrer_domain,
        "domain_mismatch": bool(domain_mismatch),
        "referrer_mismatch": bool(referrer_mismatch),
        "trusted_to_unknown": bool(trusted_to_unknown),
        "domain_similarity": round(float(similarity), 4),
        "domain_age_days": age_days,
        "suspicious_keyword_hits": suspicious_hits,
        "hidden_iframe_count": hidden_iframe_count,
        "hidden_script_external": bool(hidden_script_external),
        "sensitive_form_cross_domain": bool(sensitive_form_cross_domain),
        "redirect_count": redirects,
        "unique_redirect_domains": unique_redirect_domains,
    }
    return vec, signal_map


def _build_training_data():
    """
    Train a lightweight RF model on synthetic behavior data.
    This keeps deployment simple while still producing consistent ML output.
    """
    X = []
    y = []
    rng = np.random.default_rng(42)

    # Safe behavior
    for _ in range(1200):
        row = [
            rng.integers(0, 2),          # redirects
            rng.integers(1, 3),          # unique redirect domains
            rng.integers(0, 2),          # mismatch
            rng.integers(0, 2),          # ref mismatch
            0,                           # trusted->unknown
            rng.integers(0, 2),          # hidden iframe count
            0,                           # hidden external script
            0,                           # sensitive form cross domain
            rng.integers(0, 2),          # suspicious hits
            rng.uniform(0.75, 1.0),      # domain similarity
            rng.integers(0, 2),          # age bucket
        ]
        X.append(row)
        y.append(0)

    # Suspicious behavior
    for _ in range(1000):
        row = [
            rng.integers(1, 5),
            rng.integers(2, 6),
            1,
            rng.integers(0, 2),
            rng.integers(0, 2),
            rng.integers(0, 4),
            rng.integers(0, 2),
            rng.integers(0, 2),
            rng.integers(1, 5),
            rng.uniform(0.35, 0.9),
            rng.integers(0, 3),
        ]
        X.append(row)
        y.append(1)

    # Phishing-like behavior
    for _ in range(1000):
        row = [
            rng.integers(3, 9),
            rng.integers(3, 9),
            1,
            1,
            1,
            rng.integers(1, 6),
            1,
            1,
            rng.integers(3, 8),
            rng.uniform(0.0, 0.55),
            rng.integers(1, 3),
        ]
        X.append(row)
        y.append(2)

    return np.array(X, dtype=float), np.array(y, dtype=int)


def get_model() -> RandomForestClassifier:
    global _MODEL
    if _MODEL is None:
        X, y = _build_training_data()
        model = RandomForestClassifier(
            n_estimators=250,
            max_depth=14,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced_subsample",
        )
        model.fit(X, y)
        _MODEL = model
    return _MODEL


def classify_cross_domain_activity(payload: dict) -> dict:
    model = get_model()
    vec, signals = _feature_vector(payload)
    proba = model.predict_proba(vec.reshape(1, -1))[0]
    # class order [0,1,2] -> safe,suspicious,phishing
    safe_p, suspicious_p, phish_p = [float(x) for x in proba]
    label_idx = int(np.argmax(proba))
    label = ["safe", "suspicious", "phishing"][label_idx]

    # Blend ML probability with deterministic policy checks for higher reliability.
    deterministic_risk = 0.0
    deterministic_risk += min(signals["redirect_count"] * 0.08, 0.32)
    deterministic_risk += 0.16 if signals["domain_mismatch"] else 0.0
    deterministic_risk += 0.12 if signals["referrer_mismatch"] else 0.0
    deterministic_risk += 0.22 if signals["trusted_to_unknown"] else 0.0
    deterministic_risk += 0.24 if signals["sensitive_form_cross_domain"] else 0.0
    deterministic_risk += min(signals["hidden_iframe_count"] * 0.05, 0.15)
    deterministic_risk += 0.16 if signals["hidden_script_external"] else 0.0
    deterministic_risk += min(signals["suspicious_keyword_hits"] * 0.04, 0.2)
    if signals["domain_similarity"] < 0.35:
        deterministic_risk += 0.1
    if signals["domain_age_days"] >= 0 and signals["domain_age_days"] < 30:
        deterministic_risk += 0.08
    deterministic_risk = min(deterministic_risk, 1.0)

    ml_risk = suspicious_p * 0.6 + phish_p
    final_risk = max(0.0, min(1.0, 0.55 * ml_risk + 0.45 * deterministic_risk))

    if final_risk >= 0.75:
        label = "phishing"
    elif final_risk >= 0.45:
        label = "suspicious"
    else:
        label = "safe"

    reasons = []
    if signals["redirect_count"] >= 3:
        reasons.append("Multiple redirects detected across domains.")
    if signals["trusted_to_unknown"]:
        reasons.append("Trusted-to-unknown cross-domain transition detected.")
    if signals["sensitive_form_cross_domain"]:
        reasons.append("Sensitive form data is targeting a different domain.")
    if signals["hidden_iframe_count"] > 0:
        reasons.append("Hidden iframe activity detected.")
    if signals["hidden_script_external"]:
        reasons.append("External script loaded silently from another domain.")
    if signals["domain_mismatch"]:
        reasons.append("Current domain and target domain do not match.")
    if signals["referrer_mismatch"]:
        reasons.append("Unexpected referrer/domain relationship detected.")
    if not reasons:
        reasons.append("No strong cross-domain phishing indicators found.")

    return {
        "label": label,
        "risk_score": round(final_risk, 4),
        "probabilities": {
            "safe": round(safe_p, 4),
            "suspicious": round(suspicious_p, 4),
            "phishing": round(phish_p, 4),
        },
        "signals": signals,
        "reasons": reasons[:5],
    }


def log_suspicious_activity(event: dict, result: dict) -> None:
    if result.get("label") == "safe":
        return
    base = os.path.dirname(os.path.abspath(__file__))
    log_path = os.path.join(base, "security_events.log")
    payload = {
        "ts": int(time.time()),
        "event": event,
        "result": result,
    }
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=True) + "\n")
