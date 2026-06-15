# train_balanced_model.py
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from imblearn.over_sampling import RandomOverSampler
import joblib

from model_utils import extract_url_features


print("Loading merged dataset...")
df = pd.read_csv("merged_urls.csv")

# Convert label to numeric
df["label_num"] = df["label"].map({"legit": 0, "phishing": 1})

print("Extracting URL features...")
X = np.array([extract_url_features(u) for u in df["url"]])
y = df["label_num"].values

print("Before balancing:", dict(zip(*np.unique(y, return_counts=True))))

# BALANCING — 20k legit & 20k phishing
ros = RandomOverSampler(sampling_strategy=0.5)  
X_bal, y_bal = ros.fit_resample(X, y)

print("After balancing:", dict(zip(*np.unique(y_bal, return_counts=True))))

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X_bal, y_bal, test_size=0.2, random_state=42
)

print("Training model...")
model = RandomForestClassifier(
    n_estimators=350,
    max_depth=None,
    min_samples_split=2,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Evaluating...")
pred = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, pred))
print("\nClassification Report:\n", classification_report(y_test, pred))

# Save model
joblib.dump(model, "saved_models/model.joblib")
print("\n🎯 Model saved → saved_models/model.joblib")
