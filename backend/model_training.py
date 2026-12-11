# model_training.py
import json
import os
from datetime import datetime, timezone
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score, accuracy_score
from preprocessing import load_and_preprocess


def train_random_forest(data_path: str):
    print("Loading and preprocessing data (leakage-free split before scaling)...")
    X_train, X_test, y_train, y_test, scaler, le, features, ref_stats = load_and_preprocess(data_path)

    print("Training Random Forest baseline model...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train, y_train)

    print("Evaluating model on holdout split...")
    y_pred = model.predict(X_test)
    acc = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average="macro"))
    print(classification_report(y_test, y_pred, target_names=le.classes_))

    os.makedirs("models", exist_ok=True)
    print("Saving model files...")
    joblib.dump(model, "models/rf_model.pkl")
    joblib.dump(scaler, "models/scaler.pkl")
    joblib.dump(le, "models/label_encoder.pkl")
    joblib.dump(features, "models/features.pkl")

    metadata = {
        "version": "rf_baseline_v1_clean",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset": data_path,
        "features": features,
        "classes": [str(c) for c in le.classes_],
        "holdout_accuracy": round(acc, 4),
        "holdout_macro_f1": round(macro_f1, 4),
        "reference_stats": ref_stats,
    }
    with open("models/rf_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"[OK] Model trained and saved! Accuracy={acc:.4f}, Macro-F1={macro_f1:.4f}")
    return model


# Global Cache
_model, _scaler, _le, _features = None, None, None, None


def _load_globals():
    global _model, _scaler, _le, _features
    if _model is None:
        _model = joblib.load("models/rf_model.pkl")
        _scaler = joblib.load("models/scaler.pkl")
        _le = joblib.load("models/label_encoder.pkl")
        _features = joblib.load("models/features.pkl")


def predict_single(flow_features: dict) -> dict:
    from ml_detector import extract_and_validate_features

    _load_globals()
    validated, missing, invalid = extract_and_validate_features(flow_features, _features)
    if missing or invalid:
        raise ValueError(f"Invalid or missing flow features: missing={missing}, invalid={invalid}")

    X = np.array([[validated[f] for f in _features]], dtype=float)
    X_scaled = _scaler.transform(X)

    pred_class = _model.predict(X_scaled)[0]
    prob = _model.predict_proba(X_scaled)[0]
    confidence = float(prob.max())
    label = _le.inverse_transform([pred_class])[0]

    is_attack = label != "BENIGN"
    risk_score = int(confidence * 100) if is_attack else int((1 - confidence) * 30)

    if risk_score > 70:
        severity = "HIGH"
    elif risk_score > 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "label": label,
        "risk_score": risk_score,
        "severity": severity,
        "confidence": confidence,
        "is_attack": is_attack,
    }


if __name__ == "__main__":
    train_random_forest("data/CICIDS2017.csv")
