import json
import logging
import os
import joblib
import numpy as np
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from preprocess_ids2018 import load_and_preprocess_ids2018

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)


def main(dataset_path: str = "data/CICIDS2017.csv", max_rows: int = 25000):
    bundle_path = "models/ensemble_v2_bundle.joblib"
    if not os.path.exists(bundle_path):
        logger.error("Missing models/ensemble_v2_bundle.joblib. Run train_ensemble.py first.")
        return

    if not os.path.exists(dataset_path):
        dataset_path = "data/CSE-CIC-IDS2018.csv"

    bundle = joblib.load(bundle_path)
    split = load_and_preprocess_ids2018(dataset_path, max_rows=max_rows)
    X_hold = split["X_hold"]
    y_hold = split["y_hold"]
    classes = list(bundle["label_encoder"].classes_)

    xgb_p = bundle["xgboost"].predict_proba(X_hold)
    lgb_p = bundle["lightgbm"].predict_proba(X_hold)
    rf_p = bundle["random_forest"].predict_proba(X_hold)
    meta_x = np.hstack([xgb_p, lgb_p, rf_p])
    y_pred_ens = bundle["meta_classifier"].predict(meta_x)

    def summarize(name, y_pred):
        acc = accuracy_score(y_hold, y_pred) * 100
        f1 = f1_score(y_hold, y_pred, average="macro") * 100
        cm = confusion_matrix(y_hold, y_pred)
        fp = cm.sum(axis=0) - np.diag(cm)
        tn = cm.sum() - (cm.sum(axis=1) + cm.sum(axis=0) - np.diag(cm))
        fpr = (fp.sum() / max(fp.sum() + tn.sum(), 1)) * 100
        return {"model": name, "accuracy_pct": round(acc, 2), "macro_f1_pct": round(f1, 2), "fpr_pct": round(fpr, 2)}

    table = [
        summarize("Random Forest (base)", np.argmax(rf_p, axis=1)),
        summarize("XGBoost (base)", np.argmax(xgb_p, axis=1)),
        summarize("LightGBM (base)", np.argmax(lgb_p, axis=1)),
        summarize("Stacked Ensemble v2", y_pred_ens),
    ]
    print(json.dumps({"dataset": dataset_path, "split_strategy": split["split_strategy"], "results": table}, indent=2))
    print(classification_report(y_hold, y_pred_ens, target_names=classes))


if __name__ == "__main__":
    main()
