import json
import logging
import os
import time
from collections import Counter
from datetime import datetime, timezone

import joblib
import lightgbm as lgb
import numpy as np
import xgboost as xgb
from imblearn.over_sampling import SMOTE
from sklearn.base import clone
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import StratifiedKFold

from preprocess_ids2018 import load_and_preprocess_ids2018

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(message)s")
logger = logging.getLogger(__name__)


def tune_threshold_on_validation(model_predict_proba_fn, X_val, y_val, benign_idx: int) -> dict:
    """Tune binary attack threshold strictly on validation probabilities (never on holdout)."""
    proba = model_predict_proba_fn(X_val)
    attack_prob = 1.0 - proba[:, benign_idx]
    y_true_bin = (y_val != benign_idx).astype(int)

    best_t = 0.65
    best_f1 = -1.0
    sweep = []
    for t in [0.40, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85]:
        preds = (attack_prob >= t).astype(int)
        score = float(f1_score(y_true_bin, preds, zero_division=0))
        sweep.append({"threshold": t, "val_f1": round(score, 4)})
        if score > best_f1:
            best_f1 = score
            best_t = t
    return {"selected_threshold": best_t, "val_f1": round(best_f1, 4), "sweep": sweep}


def main(dataset_path: str = "data/CICIDS2017.csv", max_rows: int = 25000):
    if not os.path.exists(dataset_path):
        dataset_path = "data/CSE-CIC-IDS2018.csv"
    if not os.path.exists(dataset_path):
        logger.error("Dataset missing at data/CICIDS2017.csv and data/CSE-CIC-IDS2018.csv")
        return

    logger.info("1. Loading and splitting BEFORE any scaling/SMOTE (%s)...", dataset_path)
    split = load_and_preprocess_ids2018(dataset_path, max_rows=max_rows)
    X_train_raw = split["X_train"]
    y_train_raw = split["y_train"]
    X_val = split["X_val"]
    y_val = split["y_val"]
    X_hold = split["X_hold"]
    y_hold = split["y_hold"]
    scaler = split["scaler"]
    le = split["label_encoder"]
    features = split["features"]
    classes = list(le.classes_)
    n_classes = len(classes)
    benign_idx = classes.index("BENIGN") if "BENIGN" in classes else 0

    logger.info("Split strategy: %s | Train=%d Val=%d Holdout=%d", split["split_strategy"], len(X_train_raw), len(X_val), len(X_hold))

    # Apply SMOTE STRICTLY inside training split only (never on validation or holdout!)
    min_count = min(Counter(y_train_raw).values())
    if min_count >= 6:
        smote = SMOTE(sampling_strategy="not majority", k_neighbors=min(5, min_count - 1), random_state=42)
        X_train, y_train = smote.fit_resample(X_train_raw, y_train_raw)
    else:
        X_train, y_train = X_train_raw, y_train_raw

    logger.info("2. Training base models (XGBoost, LightGBM, RandomForest)...")
    t0 = time.time()
    xgb_model = xgb.XGBClassifier(
        n_estimators=120,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=42,
    )
    xgb_model.fit(X_train, y_train)

    lgbm_model = lgb.LGBMClassifier(
        n_estimators=120,
        max_depth=6,
        learning_rate=0.08,
        num_leaves=31,
        subsample=0.8,
        colsample_bytree=0.8,
        n_jobs=-1,
        random_state=42,
        verbose=-1,
    )
    lgbm_model.fit(X_train, y_train)

    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=18,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    )
    rf_model.fit(X_train, y_train)

    logger.info("3. Generating Out-Of-Fold meta features (5-fold CV on train split only)...")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    meta_oof = np.zeros((X_train.shape[0], n_classes * 3))
    for tr_i, oof_i in skf.split(X_train, y_train):
        xc = clone(xgb_model).fit(X_train[tr_i], y_train[tr_i])
        lc = clone(lgbm_model).fit(X_train[tr_i], y_train[tr_i])
        rc = clone(rf_model).fit(X_train[tr_i], y_train[tr_i])
        meta_oof[oof_i, 0:n_classes] = xc.predict_proba(X_train[oof_i])
        meta_oof[oof_i, n_classes : 2 * n_classes] = lc.predict_proba(X_train[oof_i])
        meta_oof[oof_i, 2 * n_classes : 3 * n_classes] = rc.predict_proba(X_train[oof_i])

    meta_clf = LogisticRegression(C=1.0, max_iter=1000, solver="lbfgs", random_state=42)
    meta_clf.fit(meta_oof, y_train)

    # Train Isolation Forest strictly on benign training rows
    iso_forest = IsolationForest(contamination=0.05, n_estimators=120, random_state=42, n_jobs=-1)
    iso_forest.fit(X_train[y_train == benign_idx])

    def ensemble_proba(X):
        mx = np.hstack([xgb_model.predict_proba(X), lgbm_model.predict_proba(X), rf_model.predict_proba(X)])
        return meta_clf.predict_proba(mx)

    logger.info("4. Tuning threshold on VALIDATION set...")
    val_tuning = tune_threshold_on_validation(ensemble_proba, X_val, y_val, benign_idx)

    logger.info("5. Evaluating frozen configuration on untouched HOLDOUT set...")
    y_hold_rf = rf_model.predict(X_hold)
    y_hold_xgb = xgb_model.predict(X_hold)
    y_hold_lgb = lgbm_model.predict(X_hold)
    y_hold_ens = np.argmax(ensemble_proba(X_hold), axis=1)

    metrics = {
        "rf_base_holdout_acc": round(float(accuracy_score(y_hold, y_hold_rf)), 4),
        "rf_base_holdout_f1": round(float(f1_score(y_hold, y_hold_rf, average="macro")), 4),
        "xgb_holdout_acc": round(float(accuracy_score(y_hold, y_hold_xgb)), 4),
        "lgb_holdout_acc": round(float(accuracy_score(y_hold, y_hold_lgb)), 4),
        "ensemble_holdout_acc": round(float(accuracy_score(y_hold, y_hold_ens)), 4),
        "ensemble_holdout_f1": round(float(f1_score(y_hold, y_hold_ens, average="macro")), 4),
    }
    logger.info("Holdout Metrics: %s", metrics)
    print(classification_report(y_hold, y_hold_ens, target_names=classes))

    os.makedirs("models", exist_ok=True)
    bundle = {
        "version": "stacked_ensemble_v2_leakage_free",
        "xgboost": xgb_model,
        "lightgbm": lgbm_model,
        "random_forest": rf_model,
        "meta_classifier": meta_clf,
        "isolation_forest": iso_forest,
        "scaler": scaler,
        "label_encoder": le,
        "features": features,
        "reference_stats": split["reference_stats"],
    }
    joblib.dump(bundle, "models/ensemble_v2_bundle.joblib")

    metadata = {
        "version": "stacked_ensemble_v2_leakage_free",
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dataset": dataset_path,
        "split_strategy": split["split_strategy"],
        "train_rows": int(len(X_train_raw)),
        "val_rows": int(len(X_val)),
        "holdout_rows": int(len(X_hold)),
        "features": features,
        "classes": classes,
        "validation_threshold_tuning": val_tuning,
        "holdout_metrics": metrics,
        "training_seconds": round(time.time() - t0, 2),
    }
    with open("models/ensemble_v2_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    logger.info("[OK] Saved models/ensemble_v2_bundle.joblib and models/ensemble_v2_metadata.json")


if __name__ == "__main__":
    main()
