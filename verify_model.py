import joblib, numpy as np, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model_utils import extract_url_features
import pandas as pd

model = joblib.load('saved_models/model_v4_1.joblib')
size_mb = os.path.getsize('saved_models/model_v4_1.joblib') / 1024 / 1024
print("Model: %d trees | depth=%d | size=%.1f MB" % (model.n_estimators, model.max_depth, size_mb))
print()

train = pd.read_csv('dataset_v4/train.csv')
test  = pd.read_csv('dataset_v4/test.csv')
print("Train rows: %d  | Test rows: %d" % (len(train), len(test)))
print("Train labels: %s" % dict(train['label'].value_counts()))
print("Test  labels: %s" % dict(test['label'].value_counts()))
print()

test_urls = [
    ('https://www.google.com',                             'LEGIT'),
    ('https://paypal-account-verify.xyz/secure-login',     'PHISHING'),
    ('http://192.168.0.1/bank-update?id=secure',           'PHISHING'),
    ('https://github.com/openai/gpt-4',                    'LEGIT'),
    ('https://free-prize-winner2025.top/claim-reward',     'PHISHING'),
    ('https://amazon.com/checkout',                        'LEGIT'),
    ('http://microsoft-login.support-renew.top/verify',    'PHISHING'),
]

print("--- Quick Prediction Test ---")
passed = 0
for url, expected in test_urls:
    feats = extract_url_features(url).reshape(1, -1)
    proba = model.predict_proba(feats)[0]
    risk  = proba[1]
    label = 'PHISHING' if risk >= 0.5 else 'LEGIT'
    match = 'PASS' if label == expected else 'FAIL'
    if match == 'PASS':
        passed += 1
    print("[%s] %-8s score=%.2f  %s" % (match, label, risk, url[:55]))

print()
print("Result: %d/%d passed" % (passed, len(test_urls)))
