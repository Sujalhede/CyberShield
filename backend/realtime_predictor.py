import os
import time
import numpy as np
import logging
from collections import OrderedDict

from model_manager import load_all_models

# Configure basic logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class EnsembleRealTimePredictor:
    def __init__(self, model_dir='models/'):
        self.models = load_all_models(model_dir)
        
        # LRU Cache for high-speed lookups of identical flows
        self.cache = OrderedDict()
        self.MAX_CACHE_SIZE = 1000
        self.zero_day_min_confidence = float(os.getenv("ZERO_DAY_MIN_CONFIDENCE", "0.80"))
        
        # Per-Class Threshold Dictionary (from specifications)
        self.thresholds = {
            'Benign': 0.50,
            'DDoS attacks-LOIC-HTTP': 0.70,  # Specific mapping will be handled
            'DDoS': 0.70,
            'DoS attacks-GoldenEye': 0.65,
            'DoS-GoldenEye': 0.65,
            'DoS attacks-Slowloris': 0.65,
            'DoS-Slowloris': 0.65,
            'Brute Force -Web': 0.75,
            'BruteForce-Web': 0.75,
            'Brute Force -XSS': 0.75,
            'BruteForce-XSS': 0.75,
            'SQL Injection': 0.80,
            'SQLInjection': 0.80,
            'Infilteration': 0.70,
            'Infiltration': 0.70,
            'Bot': 0.72,
            'FTP-BruteForce': 0.68,
            'SSH-Bruteforce': 0.68,
            'SSH-BruteForce': 0.68
        }
        
        # Tracking metrics
        self.stats = {
            'total_predictions': 0,
            'class_counts': {},
            'zero_day_count': 0,
            'processing_times_ms': []
        }
        
        # We need to know exactly which features the scaler expects
        # We will extract this dynamically, or assume the input dictionary keys
        self.expected_features = getattr(self.models['robust_scaler_ensemble'], 'feature_names_in_', None)

    def preprocess_flow(self, flow_dict):
        """
        Accepts raw flow dictionary from Scapy sniffer, applies robust_scaler 
        transformation, applies feature_selector, returns preprocessed numpy array.
        """
        if self.expected_features is not None:
            # Construct array in the exact order expected by the scaler
            raw_array = np.array([[flow_dict.get(f, 0) for f in self.expected_features]])
        else:
            # Fallback if feature names aren't saved in scaler:
            # Exclude non-numeric flow keys like 'ip'
            numeric_vals = [v for k, v in flow_dict.items() if isinstance(v, (int, float))]
            raw_array = np.array([numeric_vals])
            
        try:
            scaled = self.models['robust_scaler_ensemble'].transform(raw_array)
            selected = self.models['feature_selector_ensemble'].transform(scaled)
            return selected
        except Exception as e:
            logger.error(f"Preprocessing error: {e}")
            # Return dummy array matching expected dimensions if failure
            return np.zeros((1, getattr(self.models['feature_selector_ensemble'], 'k', 60)))

    def ensemble_predict(self, X):
        """
        Runs the 3 base models, stacks predictions, and outputs meta-classifier decision.
        """
        xgb_proba = self.models['xgboost_model'].predict_proba(X)
        lgbm_proba = self.models['lightgbm_base_model'].predict_proba(X)
        rf_proba = self.models['randomforest_base_model'].predict_proba(X)
        
        meta_features = np.hstack([xgb_proba, lgbm_proba, rf_proba])
        
        final_prediction_idx = self.models['meta_classifier_ensemble'].predict(meta_features)[0]
        final_confidence = self.models['meta_classifier_ensemble'].predict_proba(meta_features).max(axis=1)[0]
        
        final_class = self.models['label_encoder_ensemble'].inverse_transform([final_prediction_idx])[0]
        
        # Base model individual votes (for explainability)
        xgb_idx = xgb_proba.argmax()
        lgbm_idx = lgbm_proba.argmax()
        rf_idx = rf_proba.argmax()
        
        base_votes = {
            "xgboost": self.models['label_encoder_ensemble'].inverse_transform([xgb_idx])[0],
            "lightgbm": self.models['label_encoder_ensemble'].inverse_transform([lgbm_idx])[0],
            "random_forest": self.models['label_encoder_ensemble'].inverse_transform([rf_idx])[0]
        }
        
        return final_class, final_confidence, base_votes

    def predict_flow(self, flow_dict):
        """
        End-to-end integration of preprocessing, ensemble prediction, Isolation Forest,
        and per-class thresholding.
        """
        start_time = time.perf_counter()
        
        # Cache check using a simple hash of flow values (rounded to prevent float noise)
        cache_key = hash(tuple(round(v, 2) if isinstance(v, float) else v for k, v in flow_dict.items() if k != 'ip'))
        if cache_key in self.cache:
            result = self.cache[cache_key]
            # Update LRU
            self.cache.move_to_end(cache_key)
            return result

        # 1. Preprocess
        X = self.preprocess_flow(flow_dict)
        
        # 2. Run Ensemble Predict
        predicted_class, confidence, base_votes = self.ensemble_predict(X)
        
        # 3. Run Isolation Forest check simultaneously
        isolation_score_raw = self.models['isolation_forest_zeroday'].decision_function(X)[0]
        isolation_pred = self.models['isolation_forest_zeroday'].predict(X)[0] # -1 = anomaly, 1 = normal
        
        # 4. Decision Logic & Thresholding
        threshold = self.thresholds.get(predicted_class, 0.70) # default 0.70 if not explicitly defined
        zero_day_flag = False
        threshold_passed = True
        final_prediction = predicted_class
        final_confidence = float(confidence)
        
        # Zero-Day Check
        zero_day_confidence = float(min(1.0, max(0.5, abs(isolation_score_raw) + 0.5)))
        if predicted_class == 'Benign' and isolation_pred == -1 and zero_day_confidence >= self.zero_day_min_confidence:
            final_prediction = "ZERO-DAY THREAT - Unknown Attack Pattern"
            zero_day_flag = True
            # Convert raw anomaly score to 0-1 confidence scale. 
            # decision_function < 0 is anomaly. The more negative, the higher the confidence.
            # Using a simple squashing function for demo purposes.
            final_confidence = zero_day_confidence
        elif predicted_class != 'Benign':
            if confidence < threshold:
                final_prediction = 'Benign' # Override
                threshold_passed = False
                logger.info(f"Low Confidence - Skipped: {predicted_class} ({confidence:.2f} < {threshold})")
            else:
                final_prediction = predicted_class
                threshold_passed = True
        else:
            final_prediction = 'Benign'

        processing_time_ms = (time.perf_counter() - start_time) * 1000.0

        # Build structured result
        result = {
            "prediction": final_prediction,
            "confidence": final_confidence,
            "threshold_used": threshold,
            "threshold_passed": threshold_passed,
            "zero_day_flag": zero_day_flag,
            "base_model_votes": base_votes,
            "processing_time_ms": round(processing_time_ms, 3),
            "is_attack": final_prediction not in ["Benign"]
        }

        # Metrics tracking
        self.stats['total_predictions'] += 1
        self.stats['class_counts'][final_prediction] = self.stats['class_counts'].get(final_prediction, 0) + 1
        if zero_day_flag:
            self.stats['zero_day_count'] += 1
        self.stats['processing_times_ms'].append(processing_time_ms)
        # Keep stats array manageable
        if len(self.stats['processing_times_ms']) > 1000:
            self.stats['processing_times_ms'].pop(0)

        # Update cache
        self.cache[cache_key] = result
        if len(self.cache) > self.MAX_CACHE_SIZE:
            self.cache.popitem(last=False)

        return result

    def get_statistics(self):
        avg_time = np.mean(self.stats['processing_times_ms']) if self.stats['processing_times_ms'] else 0
        return {
            "total_predictions": self.stats['total_predictions'],
            "class_counts": self.stats['class_counts'],
            "zero_day_detections": self.stats['zero_day_count'],
            "avg_processing_time_ms": round(avg_time, 3)
        }
