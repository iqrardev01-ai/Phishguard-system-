import os
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from model_utils import build_feature_matrix  # Make sure this function is properly defined

DATA_DIR = "data"
TRAIN_PATH = os.path.join(DATA_DIR, "urls_train.csv")
TEST_PATH = os.path.join(DATA_DIR, "urls_test.csv")
MODEL_PATH = "saved_models/model.joblib"

def train_model():
    print("\nLoading TRAIN dataset...")
    train_df = pd.read_csv(TRAIN_PATH)

    print("Loading TEST dataset...")
    test_df = pd.read_csv(TEST_PATH)

    # Convert text data to features
    X_train = build_feature_matrix(train_df["url"].tolist())  # This function converts the URLs into features
    y_train = train_df["label"].map({"legit": 0, "phishing": 1}).values  # Mapping the labels to binary (0: legit, 1: phishing)

    X_test = build_feature_matrix(test_df["url"].tolist())  # Convert test URLs to features
    y_test = test_df["label"].map({"legit": 0, "phishing": 1}).values  # Labels for testing

    # Initialize and train the Random Forest classifier
    print("\nTraining RandomForest (Realistic domain-split)...")
    clf = RandomForestClassifier(
        n_estimators=400,
        min_samples_split=4,
        class_weight="balanced",  # To handle imbalanced classes
        n_jobs=-1,  # Using all available cores
        random_state=42
    )

    clf.fit(X_train, y_train)

    # Evaluate the model
    print("\nEvaluating...")
    y_pred = clf.predict(X_test)

    print("\nAccuracy:", accuracy_score(y_test, y_pred))
    print("\nClassification Report:\n", classification_report(y_test, y_pred, digits=4))
    print("\nConfusion Matrix:\n", confusion_matrix(y_test, y_pred))

    # Save the trained model to a file
    print("\nSaving model to:", MODEL_PATH)
    joblib.dump(clf, MODEL_PATH)  # Save the model as 'model.joblib'
    print("\n🎯 Model trained and saved successfully!")

if __name__ == "__main__":
    train_model()
