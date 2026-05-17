# model_training.py
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from preprocessing import load_and_preprocess

def train_random_forest(data_path: str):
    print("Loading and preprocessing data...")
    X_train, X_test, y_train, y_test, scaler, le, features = \
        load_and_preprocess(data_path)

    print("Training Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        n_jobs=-1,
        random_state=42,
        class_weight='balanced'
    )
    model.fit(X_train, y_train)

    print("Evaluating model...")
    y_pred = model.predict(X_test)
    print(classification_report(y_test, y_pred, target_names=le.classes_))

    print("Saving model files...")
    joblib.dump(model,   'models/rf_model.pkl')
    joblib.dump(scaler,  'models/scaler.pkl')
    joblib.dump(le,      'models/label_encoder.pkl')
    joblib.dump(features,'models/features.pkl')

    print("[OK] Model trained and saved successfully!")
    return model

# Global Cache
_model, _scaler, _le, _features = None, None, None, None

def _load_globals():
    global _model, _scaler, _le, _features
    if _model is None:
        _model    = joblib.load('models/rf_model.pkl')
        _scaler   = joblib.load('models/scaler.pkl')
        _le       = joblib.load('models/label_encoder.pkl')
        _features = joblib.load('models/features.pkl')

def predict_single(flow_features: dict) -> dict:
    _load_globals()

    X = np.array([[flow_features.get(f, 0) for f in _features]])
    X_scaled = _scaler.transform(X)

    pred_class = _model.predict(X_scaled)[0]
    prob       = _model.predict_proba(X_scaled)[0]
    confidence = float(prob.max())
    label      = _le.inverse_transform([pred_class])[0]

    is_attack  = label != 'BENIGN'
    risk_score = int(confidence * 100) if is_attack else int((1 - confidence) * 30)

    if risk_score > 70:
        severity = 'HIGH'
    elif risk_score > 40:
        severity = 'MEDIUM'
    else:
        severity = 'LOW'

    return {
        'label':      label,
        'risk_score': risk_score,
        'severity':   severity,
        'confidence': confidence,
        'is_attack':  is_attack
    }

if __name__ == '__main__':
    train_random_forest('data/CICIDS2017.csv')