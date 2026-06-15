# backend/app.py

import os
import logging
from urllib.parse import urlparse

import joblib
import numpy as np
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

from model_utils import extract_url_features
from reputation import reputation_score, reputation_score_explain
from content_analyzer import content_risk_score, content_risk_explain
from config import (
    MODEL_PATH,
    URL_MODEL_WEIGHT,
    REPUTATION_WEIGHT,
    CONTENT_WEIGHT,
    PHISHING_THRESHOLD,
    SUSPICIOUS_THRESHOLD,
)
from cross_domain_ml import classify_cross_domain_activity, log_suspicious_activity

# ---------------------------------
# Logging
# ---------------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("phishguard_v2")

# ---------------------------------
# Flask app
# ---------------------------------
# Resolve website folder — it sits one level up from backend/
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
WEBSITE_DIR = os.path.join(BASE_DIR, "..", "website")

app = Flask(__name__, static_folder=WEBSITE_DIR, static_url_path="")
CORS(app)

# ---------------------------------
# Global WHITELIST (always safe)
# ---------------------------------
WHITELIST_DOMAINS = [
    "google.com",
    "youtube.com",
    "youtu.be",
    "gmail.com",
    "googleusercontent.com",
    "microsoft.com",
    "live.com",
    "outlook.com",
    "office.com",
    "apple.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "wikipedia.org",
]

def is_whitelisted(url: str) -> bool:
    """
    Return True if URL domain is in safe global whitelist.
    Uses substring match so subdomains like accounts.google.com work.
    """
    try:
        netloc = urlparse(url).netloc.lower()
        # strip port if any
        if ":" in netloc:
            netloc = netloc.split(":", 1)[0]
        return any(domain in netloc for domain in WHITELIST_DOMAINS)
    except Exception as e:
        logger.warning("Whitelist check failed for %s: %s", url, e)
        return False

# ---------------------------------
# Model loading
# ---------------------------------
model = None

def load_model():
    global model
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Train model first.")
    model = joblib.load(MODEL_PATH)
    logger.info("Model loaded from %s", MODEL_PATH)

load_model()

# ---------------------------------
# Scoring helpers
# ---------------------------------
def url_model_score(url: str) -> float:
    """
    Return 0–1 risk score from ML model (0=legit, 1=phish).
    Uses V4.1 RandomForest model.
    """
    feats = extract_url_features(url).reshape(1, -1)
    proba = model.predict_proba(feats)[0]  # [prob_legit, prob_phish]
    return float(proba[1])

def combine_scores(url_risk: float, rep_risk: float, content_risk: float) -> float:
    """
    Adaptive weighted combination.
    When content analysis has no data (empty page / timeout) the URL model
    gets promoted to primary signal so known phishing URL patterns are not missed.
    """
    # If content analyzer couldn't get meaningful data, boost URL model weight
    if content_risk <= 0.1:   # page was empty / unreachable / had no signals
        # Fall back to URL + reputation only
        final_score = 0.60 * url_risk + 0.40 * rep_risk
    else:
        # Normal 3-layer weighted average
        final_score = (
            URL_MODEL_WEIGHT * url_risk +
            REPUTATION_WEIGHT * rep_risk +
            CONTENT_WEIGHT * content_risk
        )
    return max(0.0, min(1.0, final_score))

def label_from_score(score: float) -> str:
    if score >= PHISHING_THRESHOLD:
        return "phishing"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "legit"

def category_from_label(label: str) -> str:
    if label == "phishing":
        return "Phishing / Fake website"
    if label == "suspicious":
        return "Suspicious website"
    return "Safe website"


def confidence_from_score(score: float) -> str:
    distance = abs(score - 0.5)
    if distance >= 0.35:
        return "high"
    if distance >= 0.20:
        return "medium"
    return "low"

# ---------------------------------
# Basic routes
# ---------------------------------
@app.route("/")
def home():
    """Serve the PhishGuard landing page."""
    return send_from_directory(WEBSITE_DIR, "index.html")

@app.route("/<path:filename>")
def static_files(filename):
    """Serve website static assets (CSS, JS, images)."""
    return send_from_directory(WEBSITE_DIR, filename)

@app.route("/favicon.ico")
def favicon():
    return send_from_directory(WEBSITE_DIR, "favicon.ico", mimetype="image/x-icon")

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200

@app.route("/extension.zip", methods=["GET"])
def download_extension():
    """Serve the PhishGuard Chrome extension ZIP for download."""
    project_root = os.path.join(BASE_DIR, "..")
    return send_from_directory(
        os.path.abspath(project_root),
        "extension.zip",
        as_attachment=True,
        download_name="PhishGuard_Extension.zip"
    )

# ---------------------------------
# Main multi-layer endpoint
# ---------------------------------
@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Full multi-layer endpoint.
    Request: { "url": "https://..." }
    Response: {
      "url": ...,
      "final_score": ...,
      "label": "legit|suspicious|phishing|internal",
      "category": "...",
      "whitelisted": bool,
      "layers": { url_model, reputation, content }
    }
    """
    data = request.get_json(silent=True) or {}
    url = data.get("url")

    if not url or not isinstance(url, str):
        return jsonify({"error": "Missing 'url'"}), 400

    # 0) Stop scanning internal extension pages (prevent loops)
    if url.startswith("chrome-extension://"):
        return jsonify({
            "url": url,
            "final_score": 0.0,
            "label": "internal",
            "category": "Internal extension page",
            "whitelisted": True,
            "layers": {
                "url_model": 0.0,
                "reputation": 0.0,
                "content": 0.0,
            },
            "explanation": {
                "confidence": "high",
                "top_reasons": ["Internal extension URL — full URL scan skipped by design."],
                "weights": {
                    "url_model": URL_MODEL_WEIGHT,
                    "reputation": REPUTATION_WEIGHT,
                    "content": CONTENT_WEIGHT,
                },
                "formula": "N/A for internal chrome-extension:// pages",
            },
            "message": "Internal browser extension URL — scan skipped."
        }), 200

    # 1) Global whitelist shortcut (YouTube, Google, etc.)
    if is_whitelisted(url):
        logger.info("Whitelisted domain detected: %s", url)
        return jsonify({
            "url": url,
            "final_score": 0.0,
            "label": "legit",
            "category": "Safe website",
            "whitelisted": True,
            "layers": {
                "url_model": 0.0,
                "reputation": 0.0,
                "content": 0.0,
            },
            "explanation": {
                "confidence": "high",
                "top_reasons": ["Domain is in global trusted whitelist."],
                "weights": {
                    "url_model": URL_MODEL_WEIGHT,
                    "reputation": REPUTATION_WEIGHT,
                    "content": CONTENT_WEIGHT,
                },
                "formula": "final = w_url*url_model + w_rep*reputation + w_content*content",
            },
            "message": "Whitelisted global safe domain (DarkNet Shield)."
        }), 200

    try:
        # 2) Multi-layer scoring
        url_risk = url_model_score(url)
        rep_details = reputation_score_explain(url)
        content_details = content_risk_explain(url)
        rep_risk = rep_details["score"]
        content_risk = content_details["score"]

        final_score = combine_scores(url_risk, rep_risk, content_risk)
        label = label_from_score(final_score)
        category = category_from_label(label)

        top_reasons = []
        if url_risk >= 0.7:
            top_reasons.append("URL structure model found strong phishing patterns.")
        elif url_risk >= 0.5:
            top_reasons.append("URL structure appears moderately suspicious.")
        elif url_risk <= 0.2:
            top_reasons.append("URL structure appears mostly benign.")

        top_reasons.extend(rep_details.get("reasons", [])[:2])
        top_reasons.extend(content_details.get("reasons", [])[:2])
        top_reasons = list(dict.fromkeys(top_reasons))[:5]

        response = {
            "url": url,
            "final_score": round(final_score, 4),
            "label": label,
            "category": category,
            "whitelisted": False,
            "layers": {
                "url_model": round(url_risk, 4),
                "reputation": round(rep_risk, 4),
                "content": round(content_risk, 4),
            },
            "explanation": {
                "confidence": confidence_from_score(final_score),
                "top_reasons": top_reasons,
                "weights": {
                    "url_model": URL_MODEL_WEIGHT,
                    "reputation": REPUTATION_WEIGHT,
                    "content": CONTENT_WEIGHT,
                },
                "formula": "final = w_url*url_model + w_rep*reputation + w_content*content",
                "rep_signals": rep_details.get("signals", {}),
                "content_signals": content_details.get("signals", {}),
            },
        }
        return jsonify(response), 200

    except Exception as e:
        logger.exception("Analyze error: %s", e)
        return jsonify({"error": "Internal error"}), 500

# ---------------------------------
# Legacy /predict endpoint (for older extensions)
# ---------------------------------
@app.route("/predict", methods=["POST"])
def legacy_predict():
    """
    Old simple endpoint (only URL model) for compatibility.
    Request: { "url": "https://..." }
    Response: { "prediction": "phishing|legit|internal", "confidence": 0–1 }
    """
    data = request.get_json(silent=True) or {}
    url = data.get("url")

    if not url or not isinstance(url, str):
        return jsonify({"error": "Missing 'url'"}), 400

    # 0) internal extension URLs
    if url.startswith("chrome-extension://"):
        return jsonify({
            "url": url,
            "prediction": "internal",
            "confidence": 1.0,
            "whitelisted": True,
            "message": "Internal browser extension URL — scan skipped."
        }), 200

    # Whitelist shortcut even in legacy path
    if is_whitelisted(url):
        return jsonify({
            "url": url,
            "prediction": "legit",
            "confidence": 1.0,
            "whitelisted": True,
            "message": "Whitelisted global safe domain (DarkNet Shield)."
        }), 200

    try:
        url_risk = url_model_score(url)
        label = "phishing" if url_risk >= 0.5 else "legit"
        conf = url_risk if label == "phishing" else 1 - url_risk
        return jsonify({
            "url": url,
            "prediction": label,
            "confidence": round(conf, 4),
            "whitelisted": False
        }), 200
    except Exception as e:
        logger.exception("Legacy predict error: %s", e)
        return jsonify({"error": "Internal error"}), 500


@app.route("/cross-domain/analyze", methods=["POST"])
def analyze_cross_domain():
    """
    Analyze cross-domain browser activity.
    Request example:
      {
        "event_type": "redirect|fetch|xhr|form_submit|iframe|script|navigation",
        "url": "...",
        "current_domain": "...",
        "target_domain": "...",
        "referrer_domain": "...",
        "redirect_count": 0,
        "unique_redirect_domains": 1,
        "trusted_to_unknown": false,
        "sensitive_form_cross_domain": false,
        "hidden_iframe_count": 0,
        "hidden_script_external": false,
        "suspicious_keyword_hits": 0,
        "domain_age_days": -1
      }
    """
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid payload"}), 400

    try:
        result = classify_cross_domain_activity(payload)
        log_suspicious_activity(payload, result)
        return jsonify(result), 200
    except Exception as e:
        logger.exception("Cross-domain analysis error: %s", e)
        return jsonify({"error": "Internal error"}), 500

# ---------------------------------
# Local dev entrypoint
# ---------------------------------
if __name__ == "__main__":
    # Dev only (for production use waitress/gunicorn etc.)
    app.run(host="0.0.0.0", port=5000, debug=True)


