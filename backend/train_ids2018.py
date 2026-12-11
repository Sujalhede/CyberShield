import joblib
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from preprocess_ids2018 import load_and_preprocess_ids2018

def train_optimized_model(data_path: str):
    """
    Optimized training pipeline for cybersecurity intrusion detection on the CSE-CIC-IDS2018 dataset.
    """
    print(f"Loading and preprocessing data from {data_path}...")
    X_train, X_test, y_train, y_test, scaler, le, features = load_and_preprocess_ids2018(data_path)

    print("\nTraining Optimized Random Forest model...")
    # Optimized hyper-parameters for intrusion detection
    # Using class_weight='balanced' to handle any residual class imbalance.
    model = RandomForestClassifier(
        n_estimators=150,        # Increased trees for better generalization
        max_depth=25,            # Deep enough to capture complex patterns but avoids extreme overfitting
        min_samples_split=5,     # Require more samples to split, adding regularization
        min_samples_leaf=2,      # Minimum samples in leaf, adding regularization
        n_jobs=-1,               # Use all available CPU cores for speed
        random_state=42,
        class_weight='balanced'
    )
    
    # Train the model
    model.fit(X_train, y_train)

    print("\nEvaluating model on test set...")
    y_pred = model.predict(X_test)
    
    # Generate classification report
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=le.classes_))
    
    print(f"Overall Accuracy: {accuracy_score(y_test, y_pred):.4f}")

    print("\nSaving model artifacts...")
    os.makedirs('models', exist_ok=True)
    joblib.dump(model,   'models/rf_model_ids2018.pkl')
    joblib.dump(scaler,  'models/scaler_ids2018.pkl')
    joblib.dump(le,      'models/label_encoder_ids2018.pkl')
    joblib.dump(features,'models/features_ids2018.pkl')

    print("[OK] Optimized model trained and saved successfully!")
    return model

if __name__ == '__main__':
    # Update this path with the actual location of the CSE-CIC-IDS2018 dataset file
    dataset_path = 'data/CSE-CIC-IDS2018.csv'
    if os.path.exists(dataset_path):
        train_optimized_model(dataset_path)
    else:
        print(f"Dataset not found at {dataset_path}. Please place the CSE-CIC-IDS2018 CSV file in the data folder.")
