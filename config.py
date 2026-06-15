# backend/config.py

import os

# Always resolve paths relative to this file's directory
# so app.py works no matter which folder it is launched from
BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "saved_models", "model_v4_1.joblib")


# Layer weights — Content Analyzer is the PRIMARY signal
# URL model is treated as a tiebreaker only (it misclassifies unusual but legit sites)
# Reputation only checks URLHaus blacklist now (domain age removed)
URL_MODEL_WEIGHT = 0.20   # minor tiebreaker (was 0.55)
REPUTATION_WEIGHT = 0.30  # URLHaus blacklist + category check (was 0.25)
CONTENT_WEIGHT = 0.50     # PRIMARY — what's actually ON the page (was 0.20)

# Thresholds
# Real phishing URLs score 0.90-1.0; legitimate sites rarely exceed 0.75
# Raised thresholds to eliminate borderline false positives
PHISHING_THRESHOLD = 0.80    # final_score >= this -> phishing  (was 0.70)
SUSPICIOUS_THRESHOLD = 0.55  # between suspicious & safe         (was 0.45)

# HTTP timeout for fetching page content
REQUEST_TIMEOUT = 5

# For future: external APIs keys (WHOIS, SafeBrowsing, etc.)
WHOIS_ENABLED = False
SAFE_BROWSING_ENABLED = False

