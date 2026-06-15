# evaluate_model.py
# PhishGuard — Full Model Evaluation + Chart Generator
# Saves all charts to: backend/evaluation_charts/

import os, sys
import numpy as np
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")  # non-interactive backend (no display needed)
import matplotlib.pyplot as plt
import matplotlib.gridspec as gridspec
from matplotlib.colors import LinearSegmentedColormap

from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report,
    roc_curve, auc,
    precision_recall_curve, average_precision_score
)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model_utils import extract_url_features

# ── CONFIG ────────────────────────────────────────────────────
OUT_DIR    = "evaluation_charts"
MODEL_PATH = "saved_models/model_v4_1.joblib"
TRAIN_CSV  = "dataset_v4/train.csv"
TEST_CSV   = "dataset_v4/test.csv"
os.makedirs(OUT_DIR, exist_ok=True)

DARK_BG   = "#0d0d1a"
ACCENT    = "#00e5ff"
PHISH_CLR = "#ff4757"
LEGIT_CLR = "#2ed573"
WARN_CLR  = "#ffa502"
GRID_CLR  = "#1a1a2e"

plt.rcParams.update({
    "figure.facecolor":  DARK_BG,
    "axes.facecolor":    GRID_CLR,
    "axes.edgecolor":    ACCENT,
    "axes.labelcolor":   ACCENT,
    "axes.titlecolor":   "white",
    "xtick.color":       ACCENT,
    "ytick.color":       ACCENT,
    "text.color":        "white",
    "grid.color":        "#2a2a4a",
    "grid.linestyle":    "--",
    "grid.alpha":        0.5,
    "font.family":       "monospace",
    "figure.dpi":        130,
})

print("Loading model and datasets...")
model    = joblib.load(MODEL_PATH)
train_df = pd.read_csv(TRAIN_CSV)
test_df  = pd.read_csv(TEST_CSV)

print("Extracting features from test set (%d rows)..." % len(test_df))

def extract_features(df):
    feats = []
    for i, url in enumerate(df["url"]):
        if i % 5000 == 0:
            print("  %d / %d" % (i, len(df)))
        try:
            feats.append(extract_url_features(str(url)))
        except Exception:
            feats.append(np.zeros(17))
    return np.array(feats, dtype=float)

X_test  = extract_features(test_df)
y_test  = (test_df["label"] == "phishing").astype(int).values
y_prob  = model.predict_proba(X_test)[:, 1]
y_pred  = (y_prob >= 0.5).astype(int)

# ── METRICS ──────────────────────────────────────────────────
acc  = accuracy_score(y_test, y_pred)
prec = precision_score(y_test, y_pred)
rec  = recall_score(y_test, y_pred)
f1   = f1_score(y_test, y_pred)
cm   = confusion_matrix(y_test, y_pred)
tn, fp, fn, tp = cm.ravel()
specificity = tn / (tn + fp)

fpr, tpr, _ = roc_curve(y_test, y_prob)
roc_auc      = auc(fpr, tpr)

prec_curve, rec_curve, _ = precision_recall_curve(y_test, y_prob)
avg_prec                  = average_precision_score(y_test, y_prob)

print("\n=== EVALUATION RESULTS ===")
print("Accuracy    : %.4f  (%.2f%%)" % (acc,  acc*100))
print("Precision   : %.4f  (%.2f%%)" % (prec, prec*100))
print("Recall      : %.4f  (%.2f%%)" % (rec,  rec*100))
print("F1-Score    : %.4f  (%.2f%%)" % (f1,   f1*100))
print("Specificity : %.4f  (%.2f%%)" % (specificity, specificity*100))
print("ROC-AUC     : %.4f" % roc_auc)
print("Avg Precision: %.4f" % avg_prec)
print("Confusion Matrix:")
print("  TN=%d  FP=%d" % (tn, fp))
print("  FN=%d  TP=%d" % (fn, tp))
print(classification_report(y_test, y_pred, target_names=["Legit", "Phishing"]))


# ────────────────────────────────────────────────────────────
# CHART 1 — KPI Dashboard (Metrics Overview)
# ────────────────────────────────────────────────────────────
print("\nGenerating Chart 1: KPI Dashboard...")

fig, axes = plt.subplots(1, 5, figsize=(16, 4))
fig.suptitle("PhishGuard — Model Performance Dashboard", fontsize=14, color="white", fontweight="bold", y=1.02)
fig.patch.set_facecolor(DARK_BG)

kpis = [
    ("Accuracy",    acc*100,  LEGIT_CLR),
    ("Precision",   prec*100, ACCENT),
    ("Recall",      rec*100,  WARN_CLR),
    ("F1-Score",    f1*100,   "#a29bfe"),
    ("ROC-AUC",     roc_auc*100, PHISH_CLR),
]

for ax, (label, val, color) in zip(axes, kpis):
    ax.set_facecolor(GRID_CLR)
    theta = np.linspace(0, 2*np.pi, 300)
    # background circle
    ax.plot(np.cos(theta), np.sin(theta), color="#2a2a4a", linewidth=8)
    # progress arc
    end = 2*np.pi * (val/100)
    thetaA = np.linspace(np.pi/2, np.pi/2 - end, 300)
    ax.plot(np.cos(thetaA), np.sin(thetaA), color=color, linewidth=8)
    ax.text(0, 0.05, "%.1f%%" % val, ha="center", va="center", fontsize=15, color="white", fontweight="bold")
    ax.text(0, -0.35, label, ha="center", va="center", fontsize=9, color=color)
    ax.set_xlim(-1.3, 1.3); ax.set_ylim(-1.3, 1.3)
    ax.axis("off")

plt.tight_layout()
path1 = os.path.join(OUT_DIR, "01_kpi_dashboard.png")
plt.savefig(path1, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path1)


# ────────────────────────────────────────────────────────────
# CHART 2 — Confusion Matrix
# ────────────────────────────────────────────────────────────
print("Generating Chart 2: Confusion Matrix...")

fig, ax = plt.subplots(figsize=(7, 6))
fig.patch.set_facecolor(DARK_BG)
ax.set_facecolor(DARK_BG)

cmap = LinearSegmentedColormap.from_list("phish", [DARK_BG, PHISH_CLR])
im = ax.imshow(cm, cmap=cmap)

labels = ["Legit", "Phishing"]
ax.set_xticks([0,1]); ax.set_yticks([0,1])
ax.set_xticklabels(labels, fontsize=12); ax.set_yticklabels(labels, fontsize=12)
ax.set_xlabel("Predicted Label", fontsize=12, labelpad=10)
ax.set_ylabel("Actual Label",    fontsize=12, labelpad=10)
ax.set_title("Confusion Matrix", fontsize=14, color="white", pad=15)

for i in range(2):
    for j in range(2):
        color = "white" if cm[i,j] < cm.max()/2 else DARK_BG
        ax.text(j, i, "{:,}".format(cm[i,j]), ha="center", va="center", fontsize=18, fontweight="bold", color=color)

# Annotations
annots = [("TN", LEGIT_CLR), ("FP", PHISH_CLR), ("FN", WARN_CLR), ("TP", LEGIT_CLR)]
for idx, (label, clr) in enumerate(annots):
    r, c = divmod(idx, 2)
    ax.text(c, r + 0.35, label, ha="center", va="center", fontsize=9, color=clr, fontstyle="italic")

plt.tight_layout()
path2 = os.path.join(OUT_DIR, "02_confusion_matrix.png")
plt.savefig(path2, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path2)


# ────────────────────────────────────────────────────────────
# CHART 3 — ROC Curve
# ────────────────────────────────────────────────────────────
print("Generating Chart 3: ROC Curve...")

fig, ax = plt.subplots(figsize=(7, 6))
fig.patch.set_facecolor(DARK_BG)
ax.plot(fpr, tpr, color=PHISH_CLR, linewidth=2.5, label="ROC curve (AUC = %.4f)" % roc_auc)
ax.fill_between(fpr, tpr, alpha=0.15, color=PHISH_CLR)
ax.plot([0,1], [0,1], color=ACCENT, linestyle="--", linewidth=1.2, label="Random classifier")
ax.set_xlabel("False Positive Rate", fontsize=12)
ax.set_ylabel("True Positive Rate",  fontsize=12)
ax.set_title("ROC Curve — Receiver Operating Characteristic", fontsize=13, color="white")
ax.legend(loc="lower right", fontsize=10, facecolor=GRID_CLR, edgecolor=ACCENT)
ax.grid(True)
ax.set_xlim([0,1]); ax.set_ylim([0,1.02])

path3 = os.path.join(OUT_DIR, "03_roc_curve.png")
plt.savefig(path3, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path3)


# ────────────────────────────────────────────────────────────
# CHART 4 — Precision-Recall Curve
# ────────────────────────────────────────────────────────────
print("Generating Chart 4: Precision-Recall Curve...")

fig, ax = plt.subplots(figsize=(7, 6))
fig.patch.set_facecolor(DARK_BG)
ax.plot(rec_curve, prec_curve, color=ACCENT, linewidth=2.5,
        label="PR curve (AP = %.4f)" % avg_prec)
ax.fill_between(rec_curve, prec_curve, alpha=0.15, color=ACCENT)
ax.axhline(y=sum(y_test)/len(y_test), color=WARN_CLR, linestyle="--",
           linewidth=1.2, label="Baseline (random)")
ax.set_xlabel("Recall",    fontsize=12)
ax.set_ylabel("Precision", fontsize=12)
ax.set_title("Precision-Recall Curve", fontsize=13, color="white")
ax.legend(fontsize=10, facecolor=GRID_CLR, edgecolor=ACCENT)
ax.grid(True)
ax.set_xlim([0,1]); ax.set_ylim([0,1.05])

path4 = os.path.join(OUT_DIR, "04_precision_recall.png")
plt.savefig(path4, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path4)


# ────────────────────────────────────────────────────────────
# CHART 5 — Feature Importance (Top 17)
# ────────────────────────────────────────────────────────────
print("Generating Chart 5: Feature Importance...")

feature_names = [
    "url_length", "hostname_length", "path_length", "query_length",
    "digit_count", "letter_count", "special_count", "num_subdomains",
    "uses_https", "https_in_domain", "has_ip", "suspicious_count",
    "tld_length", "tld_is_weird", "digit_ratio", "special_ratio", "entropy"
]
importances = model.feature_importances_
sorted_idx  = np.argsort(importances)
colors_bar  = [PHISH_CLR if importances[i] > np.median(importances) else ACCENT for i in sorted_idx]

fig, ax = plt.subplots(figsize=(10, 7))
fig.patch.set_facecolor(DARK_BG)
bars = ax.barh([feature_names[i] for i in sorted_idx], importances[sorted_idx],
               color=colors_bar, edgecolor="none", height=0.7)
for bar, val in zip(bars, importances[sorted_idx]):
    ax.text(val + 0.001, bar.get_y() + bar.get_height()/2,
            "%.4f" % val, va="center", fontsize=8, color="white")
ax.set_xlabel("Feature Importance (Gini)", fontsize=12)
ax.set_title("Feature Importance — RandomForest V4.1", fontsize=13, color="white")
ax.grid(True, axis="x")
ax.set_xlim([0, max(importances)*1.18])

path5 = os.path.join(OUT_DIR, "05_feature_importance.png")
plt.savefig(path5, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path5)


# ────────────────────────────────────────────────────────────
# CHART 6 — Score Distribution (legit vs phishing)
# ────────────────────────────────────────────────────────────
print("Generating Chart 6: Score Distribution...")

phish_scores = y_prob[y_test == 1]
legit_scores  = y_prob[y_test == 0]

fig, ax = plt.subplots(figsize=(10, 5))
fig.patch.set_facecolor(DARK_BG)
bins = np.linspace(0, 1, 60)
ax.hist(legit_scores,  bins=bins, color=LEGIT_CLR,  alpha=0.75, label="Legit URLs",    edgecolor="none")
ax.hist(phish_scores,  bins=bins, color=PHISH_CLR,  alpha=0.75, label="Phishing URLs", edgecolor="none")
ax.axvline(x=0.45, color=WARN_CLR,  linestyle="--", linewidth=1.5, label="Suspicious threshold (0.45)")
ax.axvline(x=0.70, color="#ff6b81", linestyle="--", linewidth=1.5, label="Phishing threshold (0.70)")
ax.set_xlabel("Phishing Probability Score", fontsize=12)
ax.set_ylabel("Number of URLs",             fontsize=12)
ax.set_title("Score Distribution — Legit vs Phishing", fontsize=13, color="white")
ax.legend(fontsize=10, facecolor=GRID_CLR, edgecolor=ACCENT)
ax.grid(True)

path6 = os.path.join(OUT_DIR, "06_score_distribution.png")
plt.savefig(path6, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path6)


# ────────────────────────────────────────────────────────────
# CHART 7 — Dataset Composition Bar Chart
# ────────────────────────────────────────────────────────────
print("Generating Chart 7: Dataset Composition...")

tr_legit  = (train_df["label"] == "legit").sum()
tr_phish  = (train_df["label"] == "phishing").sum()
te_legit  = (test_df["label"]  == "legit").sum()
te_phish  = (test_df["label"]  == "phishing").sum()

fig, axes = plt.subplots(1, 2, figsize=(12, 5))
fig.patch.set_facecolor(DARK_BG)
fig.suptitle("Dataset Composition", fontsize=14, color="white", fontweight="bold")

for ax, (title, legit, phish) in zip(axes, [
        ("Training Set", tr_legit, tr_phish),
        ("Test Set",     te_legit, te_phish)]):
    bars = ax.bar(["Legit", "Phishing"], [legit, phish],
                  color=[LEGIT_CLR, PHISH_CLR], width=0.5, edgecolor="none")
    for b in bars:
        ax.text(b.get_x()+b.get_width()/2, b.get_height()+500,
                "{:,}".format(int(b.get_height())), ha="center", va="bottom",
                fontsize=11, color="white", fontweight="bold")
    ax.set_title(title, fontsize=12, color="white")
    ax.set_ylabel("Number of URLs", fontsize=10)
    ax.set_ylim([0, max(legit, phish)*1.18])
    ax.grid(True, axis="y")
    ax.set_facecolor(GRID_CLR)

plt.tight_layout()
path7 = os.path.join(OUT_DIR, "07_dataset_composition.png")
plt.savefig(path7, bbox_inches="tight", facecolor=DARK_BG)
plt.close()
print("  Saved:", path7)


# ────────────────────────────────────────────────────────────
# FINAL SUMMARY
# ────────────────────────────────────────────────────────────
print("\n" + "="*55)
print("ALL CHARTS SAVED to: backend/" + OUT_DIR + "/")
print("="*55)
print("01_kpi_dashboard.png       - Accuracy / Precision / Recall / F1 / AUC")
print("02_confusion_matrix.png    - TP / TN / FP / FN counts")
print("03_roc_curve.png           - ROC curve with AUC score")
print("04_precision_recall.png    - Precision-Recall tradeoff")
print("05_feature_importance.png  - Which URL features matter most")
print("06_score_distribution.png  - Phishing probability scores histogram")
print("07_dataset_composition.png - Train/test split bar charts")
print("="*55)
print("\nFINAL METRICS SUMMARY:")
print("  Accuracy    : %.2f%%" % (acc*100))
print("  Precision   : %.2f%%" % (prec*100))
print("  Recall      : %.2f%%" % (rec*100))
print("  F1-Score    : %.2f%%" % (f1*100))
print("  Specificity : %.2f%%" % (specificity*100))
print("  ROC-AUC     : %.4f"   % roc_auc)
print("  True Positive  (correct phishing): %d" % tp)
print("  True Negative  (correct legit)   : %d" % tn)
print("  False Positive (legit as phishing): %d" % fp)
print("  False Negative (phishing as legit): %d" % fn)
