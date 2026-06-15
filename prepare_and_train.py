# prepare_and_train.py
# ============================================================
# PhishGuard - Dataset Preparation + Model Training Pipeline
#
# Supports:
#   1. PhishTank  -> verified_online.csv  (phishing URLs)
#   2. Kaggle     -> phishing_site_urls.csv (optional, mixed)
#   3. Tranco     -> top-1m.csv (optional, legit URLs)
#
# Output:
#   dataset_v4/train.csv
#   dataset_v4/test.csv
#   saved_models/model_v4_1.joblib
# ============================================================

import os
import sys
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model_utils import extract_url_features

# ============================================================
# CONFIGURATION
# ============================================================

PHISHTANK_CSV = "verified_online.csv"     # REQUIRED - phishing only
KAGGLE_CSV    = "phishing_site_urls.csv"  # OPTIONAL - download from Kaggle
TRANCO_CSV    = "top-1m.csv"              # OPTIONAL - download from tranco-list.eu

OUT_DIR       = "dataset_v4"
TRAIN_OUT     = f"{OUT_DIR}/train.csv"
TEST_OUT      = f"{OUT_DIR}/test.csv"
MODEL_OUT     = "saved_models/model_v4_1.joblib"

MAX_LEGIT     = 100000   # Tranco has 1M domains - use more
MAX_PHISHING  = 100000  # PhishTank + Kaggle combined

# ============================================================
# STEP 1 - Load PhishTank (phishing only)
# ============================================================

print("=" * 60)
print("STEP 1: Loading PhishTank dataset...")

phish_rows = []

if os.path.exists(PHISHTANK_CSV):
    pt = pd.read_csv(PHISHTANK_CSV, low_memory=False)
    print(f"  PhishTank columns: {pt.columns.tolist()}")

    url_col = None
    for col in pt.columns:
        if col.strip().lower() == "url":
            url_col = col
            break

    if url_col:
        pt_urls = pt[url_col].dropna().astype(str)
        pt_urls = pt_urls[pt_urls.str.startswith("http")]
        pt_urls = pt_urls.head(MAX_PHISHING)
        phish_rows.append(pd.DataFrame({"url": pt_urls, "label": "phishing"}))
        print(f"  [OK] PhishTank phishing URLs loaded: {len(pt_urls):,}")
    else:
        print("  [WARN] Could not find 'url' column in PhishTank CSV.")
else:
    print(f"  [WARN] PhishTank file not found: {PHISHTANK_CSV}")

# ============================================================
# STEP 2 - Load Kaggle dataset (optional)
# ============================================================

print("\nSTEP 2: Loading Kaggle dataset (optional)...")

legit_rows      = []
kaggle_phishing = []

if os.path.exists(KAGGLE_CSV):
    kg = pd.read_csv(KAGGLE_CSV, low_memory=False)
    print(f"  Kaggle columns: {kg.columns.tolist()}")

    url_col   = None
    label_col = None
    for col in kg.columns:
        if col.strip().lower() in ["url", "urls"]:
            url_col = col
        if col.strip().lower() in ["label", "type", "class"]:
            label_col = col

    if url_col and label_col:
        kg_phish = kg[kg[label_col].str.lower().isin(["bad", "phishing", "1"])][url_col].dropna().astype(str)
        kg_legit = kg[kg[label_col].str.lower().isin(["good", "legitimate", "legit", "0"])][url_col].dropna().astype(str)
        kaggle_phishing.append(pd.DataFrame({"url": kg_phish, "label": "phishing"}))
        legit_rows.append(pd.DataFrame({"url": kg_legit, "label": "legit"}))
        print(f"  [OK] Kaggle phishing: {len(kg_phish):,}  |  legit: {len(kg_legit):,}")
    else:
        print("  [WARN] Could not identify url/label columns in Kaggle CSV.")
else:
    print(f"  [INFO] Kaggle CSV not found ({KAGGLE_CSV}) - skipping.")
    print("  Download from: https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls")

# ============================================================
# STEP 3 - Load Tranco top-1M legit domains (optional)
# ============================================================

print("\nSTEP 3: Loading Tranco legit domains (optional)...")

if os.path.exists(TRANCO_CSV):
    tr = pd.read_csv(TRANCO_CSV, header=None, names=["rank", "domain"])
    tr_urls = ("https://" + tr["domain"].dropna().astype(str)).head(MAX_LEGIT)
    legit_rows.append(pd.DataFrame({"url": tr_urls, "label": "legit"}))
    print(f"  [OK] Tranco legit URLs loaded: {len(tr_urls):,}")
else:
    print(f"  [INFO] Tranco CSV not found ({TRANCO_CSV}) - skipping.")
    print("  Download from: https://tranco-list.eu/")

# ============================================================
# STEP 4 - Combine, balance, deduplicate
# ============================================================

print("\nSTEP 4: Combining all datasets...")

all_phishing = pd.concat(phish_rows + kaggle_phishing, ignore_index=True) \
               if (phish_rows or kaggle_phishing) else pd.DataFrame(columns=["url","label"])
all_legit    = pd.concat(legit_rows, ignore_index=True) \
               if legit_rows else pd.DataFrame(columns=["url","label"])

# Fallback: use existing legit CSV if nothing else is available
if len(all_legit) == 0:
    fallback = os.path.join(OUT_DIR, "legit_50k.csv")
    if os.path.exists(fallback):
        all_legit = pd.read_csv(fallback)
        print(f"  [INFO] Using existing legit fallback: {fallback} ({len(all_legit):,} rows)")
    else:
        print("  [ERROR] No legit URLs available! Provide Kaggle or Tranco dataset.")
        sys.exit(1)

all_phishing = all_phishing.drop_duplicates(subset="url")
all_legit    = all_legit.drop_duplicates(subset="url")

n = min(len(all_phishing), len(all_legit), MAX_PHISHING)
all_phishing = all_phishing.sample(n=min(n, len(all_phishing)), random_state=42)
all_legit    = all_legit.sample(n=min(n, len(all_legit)), random_state=42)

print(f"  Phishing: {len(all_phishing):,} | Legit: {len(all_legit):,}")

combined = pd.concat([all_phishing, all_legit], ignore_index=True).sample(frac=1, random_state=42)
print(f"  Total combined: {len(combined):,}")

# ============================================================
# STEP 5 - Train/Test split -> save CSVs
# ============================================================

print("\nSTEP 5: Splitting and saving train/test CSVs...")

os.makedirs(OUT_DIR, exist_ok=True)
os.makedirs("saved_models", exist_ok=True)

train_df, test_df = train_test_split(combined, test_size=0.2, random_state=42, stratify=combined["label"])
train_df.to_csv(TRAIN_OUT, index=False)
test_df.to_csv(TEST_OUT,   index=False)
print(f"  train.csv: {len(train_df):,} rows saved to {TRAIN_OUT}")
print(f"  test.csv:  {len(test_df):,} rows saved to  {TEST_OUT}")

# ============================================================
# STEP 6 - Feature extraction
# ============================================================

print("\nSTEP 6: Extracting URL features (may take several minutes)...")

def extract_features(df):
    feats = []
    total = len(df)
    for i, url in enumerate(df["url"]):
        if i % 5000 == 0:
            print(f"  Processing {i:,}/{total:,}...")
        try:
            feats.append(extract_url_features(str(url)))
        except Exception:
            feats.append(np.zeros(17))
    return np.array(feats, dtype=float)

X_train = extract_features(train_df)
y_train = (train_df["label"] == "phishing").astype(int).values

X_test  = extract_features(test_df)
y_test  = (test_df["label"] == "phishing").astype(int).values

print(f"  Train shape: {X_train.shape}  |  Test shape: {X_test.shape}")

# ============================================================
# STEP 7 - Stage 1: Base RandomForest
# ============================================================

print("\nSTEP 7: Stage 1 - Training base RandomForest (600 trees)...")

base_model = RandomForestClassifier(
    n_estimators=600,
    max_depth=24,
    min_samples_split=4,
    min_samples_leaf=2,
    bootstrap=True,
    class_weight="balanced",
    n_jobs=-1,
    random_state=42,
)
base_model.fit(X_train, y_train)
base_preds = base_model.predict(X_train)
mis_idx    = np.where(base_preds != y_train)[0]
print(f"  Stage 1 train accuracy: {accuracy_score(y_train, base_preds)*100:.2f}%")
print(f"  Hard (misclassified) samples: {len(mis_idx):,}")

# ============================================================
# STEP 8 - Stage 2: Hard Negative Mining + Final Model
# ============================================================

print("\nSTEP 8: Stage 2 - Hard negative mining + final model (750 trees)...")

if len(mis_idx) > 0:
    X_hard = X_train[mis_idx]
    y_hard = y_train[mis_idx]
    X_final = np.concatenate([X_train, X_hard, X_hard], axis=0)
    y_final = np.concatenate([y_train, y_hard, y_hard], axis=0)
else:
    X_final, y_final = X_train, y_train

print(f"  Final training size (with hard cases): {X_final.shape[0]:,}")

final_model = RandomForestClassifier(
    n_estimators=750,
    max_depth=24,
    min_samples_split=4,
    min_samples_leaf=2,
    bootstrap=True,
    class_weight="balanced_subsample",
    n_jobs=-1,
    random_state=42,
)
final_model.fit(X_final, y_final)

# ============================================================
# STEP 9 - Evaluation
# ============================================================

print("\n" + "=" * 60)
print("STEP 9: FINAL MODEL EVALUATION")
print("=" * 60)

y_pred = final_model.predict(X_test)
acc    = accuracy_score(y_test, y_pred)
print(f"\nTest Accuracy: {acc * 100:.2f}%\n")
print("Classification Report:")
print(classification_report(y_test, y_pred, target_names=["legit", "phishing"]))
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# ============================================================
# STEP 10 - Save model
# ============================================================

joblib.dump(final_model, MODEL_OUT)
print(f"\nModel saved -> {MODEL_OUT}")
print("=" * 60)
print("Training COMPLETE! Restart Flask backend to use the new model.")
print("=" * 60)
