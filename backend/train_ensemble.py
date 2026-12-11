import os
import time
import numpy as np
import pandas as pd
from collections import Counter
import logging

from sklearn.model_selection import train_test_split, StratifiedKFold, RandomizedSearchCV
from sklearn.preprocessing import LabelEncoder, RobustScaler
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, IsolationForest

import xgboost as xgb
import lightgbm as lgb
from imblearn.over_sampling import SMOTE

from model_manager import save_all_models

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(message)s')
logger = logging.getLogger(__name__)

def main():
    # PART 1: DATASET PREPARATION
    dataset_path = 'data/CSE-CIC-IDS2018.csv'
    logger.info("================================================================")
    logger.info("PART 1 — DATASET PREPARATION (CSE-CIC-IDS2018)")
    logger.info("================================================================")
    
    if not os.path.exists(dataset_path):
        logger.error(f"Dataset missing at {dataset_path}. Please download it first.")
        return

    logger.info("1. Loading dataset...")
    df = pd.read_csv(dataset_path, low_memory=False)
    
    logger.info("2. Cleaning Data...")
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df.drop_duplicates(inplace=True)
    
    # Remove constant columns
    df = df.loc[:, df.apply(pd.Series.nunique) != 1]
    
    # Strip whitespace from columns
    df.columns = df.columns.str.strip()
    
    # Extract labels and remove the label column
    label_col = 'Label'
    if label_col not in df.columns:
        potential = [c for c in df.columns if 'label' in c.lower() or 'class' in c.lower()]
        label_col = potential[0] if potential else None
        
    if not label_col:
        raise ValueError("Could not identify label column.")
        
    y_raw = df[label_col].astype(str).str.strip()
    X_raw = df.drop(columns=[label_col])
    
    logger.info("3. Handling Class Imbalance with SMOTE...")
    logger.info(f"Class distribution before SMOTE: {Counter(y_raw)}")
    smote = SMOTE(sampling_strategy='not majority', random_state=42)
    # Note: For SMOTE on raw data, ensure no categorical features remain, 
    # but IDS2018 flow features are generally numeric.
    X_smoted, y_smoted = smote.fit_resample(X_raw, y_raw)
    logger.info(f"Class distribution after SMOTE: {Counter(y_smoted)}")
    
    logger.info("4. Label Encoding...")
    # Exact mapping requested
    target_classes = {
        "Benign": 0,
        "DDoS attacks-LOIC-HTTP": 1,
        "DoS attacks-GoldenEye": 2,
        "DoS attacks-Slowloris": 3,
        "Brute Force -Web": 4,
        "Brute Force -XSS": 5,
        "SQL Injection": 6,
        "Infilteration": 7,
        "Bot": 8,
        "FTP-BruteForce": 9,
        "SSH-Bruteforce": 10
    }
    
    # Filter dataset to only include exactly these classes
    valid_mask = y_smoted.isin(target_classes.keys())
    X_smoted = X_smoted[valid_mask]
    y_smoted = y_smoted[valid_mask]
    
    # Encode
    le = LabelEncoder()
    # To enforce exact mapping, we map manually and then fit LabelEncoder so classes_ aligns
    y_mapped = y_smoted.map(target_classes)
    # Mocking Label Encoder to keep interface standard
    le.classes_ = np.array([k for k, v in sorted(target_classes.items(), key=lambda item: item[1])])
    y = y_mapped.values

    logger.info("5 & 7. Train/Test Split & Feature Scaling...")
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X_smoted, y, test_size=0.2, stratify=y, random_state=42
    )
    
    scaler = RobustScaler()
    X_train_scaled = scaler.fit_transform(X_train_raw)
    X_test_scaled = scaler.transform(X_test_raw)
    
    # Save feature names inside scaler for later use
    scaler.feature_names_in_ = X_train_raw.columns.tolist()

    logger.info("6. Feature Selection (Top 60)...")
    selector = SelectKBest(score_func=f_classif, k=min(60, X_train_scaled.shape[1]))
    X_train = selector.fit_transform(X_train_scaled, y_train)
    X_test = selector.transform(X_test_scaled)
    
    # Print top features
    if hasattr(selector, 'get_support'):
        selected_mask = selector.get_support()
        selected_features = np.array(X_train_raw.columns)[selected_mask]
        scores = selector.scores_[selected_mask]
        feature_scores = sorted(zip(selected_features, scores), key=lambda x: x[1], reverse=True)
        logger.info("Top Selected Features and ANOVA F-Values:")
        for name, score in feature_scores[:10]:
            logger.info(f"  {name}: {score:.2f}")
            
    logger.info("================================================================")
    logger.info("PART 2 & 3 — BASE MODELS TRAINING & HYPERPARAMETER TUNING")
    logger.info("================================================================")
    
    logger.info("Training BASE MODEL 1: XGBoost (with Tuning)...")
    t0 = time.time()
    
    xgb_base = xgb.XGBClassifier(
        n_estimators=500, max_depth=8, learning_rate=0.1, 
        subsample=0.8, colsample_bytree=0.8, eval_metric='mlogloss',
        tree_method='hist', n_jobs=-1, random_state=42
    )
    # Simple fit for base evaluation (skipping early stopping here for brevity, 
    # doing random search directly)
    
    param_distributions = {
        'n_estimators': [300, 400, 500],
        'max_depth': [6, 8, 10],
        'learning_rate': [0.05, 0.1, 0.15],
        'subsample': [0.7, 0.8, 0.9],
        'colsample_bytree': [0.7, 0.8, 0.9],
        'min_child_weight': [1, 3, 5],
        'gamma': [0, 0.1, 0.2]
    }
    
    random_search = RandomizedSearchCV(
        estimator=xgb_base, param_distributions=param_distributions,
        n_iter=20, cv=StratifiedKFold(n_splits=3), scoring='f1_weighted',
        n_jobs=-1, verbose=2, random_state=42
    )
    logger.info("Running RandomizedSearchCV for XGBoost...")
    # Taking a smaller subset for random search if data is huge to save time
    # This is a good practice for massive datasets
    subset_size = min(100000, X_train.shape[0])
    random_search.fit(X_train[:subset_size], y_train[:subset_size])
    
    logger.info(f"Best XGBoost Params: {random_search.best_params_}")
    
    # Retrain with best params on full data
    xgb_model = random_search.best_estimator_
    xgb_model.fit(X_train, y_train)
    logger.info(f"XGBoost Training Time: {time.time() - t0:.2f}s")
    
    logger.info("Training BASE MODEL 2: LightGBM...")
    t0 = time.time()
    lgbm_model = lgb.LGBMClassifier(
        n_estimators=500, max_depth=8, learning_rate=0.05, num_leaves=63,
        subsample=0.8, colsample_bytree=0.8, min_child_samples=20,
        reg_alpha=0.1, reg_lambda=0.1, n_jobs=-1, random_state=42, verbose=-1
    )
    lgbm_model.fit(X_train, y_train)
    logger.info(f"LightGBM Training Time: {time.time() - t0:.2f}s")
    
    logger.info("Training BASE MODEL 3: Random Forest...")
    t0 = time.time()
    rf_model = RandomForestClassifier(
        n_estimators=300, max_depth=20, min_samples_split=5, min_samples_leaf=2,
        max_features='sqrt', class_weight='balanced', n_jobs=-1, random_state=42
    )
    rf_model.fit(X_train, y_train)
    logger.info(f"Random Forest Training Time: {time.time() - t0:.2f}s")
    
    logger.info("================================================================")
    logger.info("PART 4 — STACKED ENSEMBLE META CLASSIFIER")
    logger.info("================================================================")
    
    logger.info("Generating Out-of-Fold (OOF) Predictions via 5-Fold CV...")
    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    
    meta_features = np.zeros((X_train.shape[0], 33)) # 11 classes * 3 models
    
    fold = 1
    for train_idx, val_idx in skf.split(X_train, y_train):
        logger.info(f"Processing Fold {fold}/5...")
        X_fold_train, X_fold_val = X_train[train_idx], X_train[val_idx]
        y_fold_train, y_fold_val = y_train[train_idx], y_train[val_idx]
        
        # Train cloned models for OOF
        from sklearn.base import clone
        xgb_clone = clone(xgb_model)
        lgbm_clone = clone(lgbm_model)
        rf_clone = clone(rf_model)
        
        xgb_clone.fit(X_fold_train, y_fold_train)
        lgbm_clone.fit(X_fold_train, y_fold_train)
        rf_clone.fit(X_fold_train, y_fold_train)
        
        # Predict Proba
        meta_features[val_idx, 0:11] = xgb_clone.predict_proba(X_fold_val)
        meta_features[val_idx, 11:22] = lgbm_clone.predict_proba(X_fold_val)
        meta_features[val_idx, 22:33] = rf_clone.predict_proba(X_fold_val)
        
        fold += 1
        
    logger.info("Training Meta Classifier (Logistic Regression)...")
    meta_clf = LogisticRegression(
        C=1.0, max_iter=1000, multi_class='multinomial', 
        solver='lbfgs', n_jobs=-1, random_state=42
    )
    meta_clf.fit(meta_features, y_train)
    
    logger.info("================================================================")
    logger.info("PART 6 — ZERO-DAY DETECTION (Isolation Forest)")
    logger.info("================================================================")
    
    logger.info("Training Isolation Forest on Benign Traffic ONLY...")
    # Benign is class 0
    benign_mask = (y_train == 0)
    X_benign = X_train[benign_mask]
    
    iso_forest = IsolationForest(
        contamination=0.05, n_estimators=200, max_samples='auto', 
        random_state=42, n_jobs=-1
    )
    iso_forest.fit(X_benign)
    
    logger.info("================================================================")
    logger.info("PART 8 — MODEL SAVING & LOADING SYSTEM")
    logger.info("================================================================")
    
    objects_to_save = {
        'xgboost_model': xgb_model,
        'lightgbm_base_model': lgbm_model,
        'randomforest_base_model': rf_model,
        'meta_classifier_ensemble': meta_clf,
        'isolation_forest_zeroday': iso_forest,
        'robust_scaler_ensemble': scaler,
        'label_encoder_ensemble': le,
        'feature_selector_ensemble': selector
    }
    
    metadata = {
        'feature_count': X_train.shape[1],
        'class_names': list(target_classes.keys()),
        'threshold_values': {
            'Benign': 0.50, 'DDoS attacks-LOIC-HTTP': 0.70, 'DoS attacks-GoldenEye': 0.65,
            'DoS attacks-Slowloris': 0.65, 'Brute Force -Web': 0.75, 'Brute Force -XSS': 0.75,
            'SQL Injection': 0.80, 'Infilteration': 0.70, 'Bot': 0.72,
            'FTP-BruteForce': 0.68, 'SSH-Bruteforce': 0.68
        }
    }
    
    save_all_models(save_dir='models/', objects=objects_to_save, metadata=metadata)
    
    logger.info("Training pipeline complete! Please run evaluate_ensemble.py for reports.")

if __name__ == "__main__":
    main()
