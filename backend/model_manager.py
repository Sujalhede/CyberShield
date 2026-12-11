import os
import json
import joblib
from datetime import datetime
import numpy as np
import logging

# Configure basic logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def save_all_models(save_dir='models/', objects=None, metadata=None):
    """
    Saves all ensemble models, scalers, and encoders.
    objects dict should contain:
    - xgboost_base_model
    - lightgbm_base_model
    - randomforest_base_model
    - xgboost_tuned_model (optional, replaces base)
    - meta_classifier_ensemble
    - isolation_forest_zeroday
    - robust_scaler_ensemble
    - label_encoder_ensemble
    - feature_selector_ensemble
    """
    if objects is None:
        logger.error("No objects provided to save.")
        return

    os.makedirs(save_dir, exist_ok=True)
    
    saved_files = []
    
    for name, obj in objects.items():
        if obj is not None:
            file_path = os.path.join(save_dir, f"{name}.pkl")
            try:
                joblib.dump(obj, file_path)
                saved_files.append(file_path)
            except Exception as e:
                logger.error(f"Failed to save {name}: {e}")

    # Save metadata
    if metadata:
        metadata['training_date'] = datetime.utcnow().isoformat()
        metadata['dataset_used'] = "CSE-CIC-IDS2018"
        meta_path = os.path.join(save_dir, 'ensemble_metadata.json')
        try:
            with open(meta_path, 'w') as f:
                json.dump(metadata, f, indent=4)
            saved_files.append(meta_path)
        except Exception as e:
            logger.error(f"Failed to save metadata: {e}")

    logger.info(f"Successfully saved all models! ({len(saved_files)} files in {save_dir})")


def load_all_models(model_dir='models/'):
    """
    Loads all required models for the Stacked Ensemble and Zero-Day detection.
    """
    expected_files = [
        'xgboost_tuned_model.pkl', # fallback to xgboost_base_model.pkl handled below
        'lightgbm_base_model.pkl',
        'randomforest_base_model.pkl',
        'meta_classifier_ensemble.pkl',
        'isolation_forest_zeroday.pkl',
        'robust_scaler_ensemble.pkl',
        'label_encoder_ensemble.pkl',
        'feature_selector_ensemble.pkl'
    ]
    
    loaded_objects = {}
    
    for file_name in expected_files:
        path = os.path.join(model_dir, file_name)
        obj_name = file_name.replace('.pkl', '')
        
        # Handle the tuned vs base xgboost gracefully
        if file_name == 'xgboost_tuned_model.pkl' and not os.path.exists(path):
            logger.warning(f"{file_name} not found, falling back to xgboost_model.pkl")
            path = os.path.join(model_dir, 'xgboost_model.pkl')
            obj_name = 'xgboost_model' # unified name
        elif file_name == 'xgboost_tuned_model.pkl':
             obj_name = 'xgboost_model'

        try:
            if not os.path.exists(path):
                logger.error(f"CRITICAL: Required model file missing: {path}")
                raise FileNotFoundError(f"Missing {path}")
                
            loaded_objects[obj_name] = joblib.load(path)
        except Exception as e:
            logger.error(f"Failed to load {file_name}: {e}")
            raise

    logger.info("Successfully loaded all ensemble models and preprocessing objects.")
    return loaded_objects


def verify_model_integrity(model_dir='models/'):
    """
    Verifies that all files exist and a dummy prediction can be executed successfully.
    """
    logger.info("Starting model integrity check...")
    try:
        models = load_all_models(model_dir)
    except Exception as e:
        logger.error("FAIL: Could not load all models.")
        return False
        
    try:
        # Dummy data matching top 60 features shape (we assume 60 from feature selection)
        dummy_X = np.zeros((1, 60))
        
        # Test base models
        xgb_proba = models['xgboost_model'].predict_proba(dummy_X)
        lgbm_proba = models['lightgbm_base_model'].predict_proba(dummy_X)
        rf_proba = models['randomforest_base_model'].predict_proba(dummy_X)
        
        # Test stacking
        meta_features = np.hstack([xgb_proba, lgbm_proba, rf_proba])
        meta_pred = models['meta_classifier_ensemble'].predict(meta_features)
        
        # Test IF
        if_pred = models['isolation_forest_zeroday'].predict(dummy_X)
        
        # Test preprocessors
        dummy_raw = np.zeros((1, 78)) # typical input size
        scaled = models['robust_scaler_ensemble'].transform(dummy_raw)
        selected = models['feature_selector_ensemble'].transform(scaled)
        
        # Test Label Encoder
        dummy_class = models['label_encoder_ensemble'].inverse_transform([0])
        
        logger.info("PASS: Model Integrity Check Successful.")
        return True
    except Exception as e:
        logger.error(f"FAIL: Integrity Check Failed during prediction test: {e}")
        return False

if __name__ == "__main__":
    verify_model_integrity()
