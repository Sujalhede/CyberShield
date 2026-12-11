import json
import logging
import math
import os
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

logger = logging.getLogger(__name__)

REQUIRED_FLOW_FEATURES: List[str] = [
    "Flow_Duration",
    "Total_Fwd_Packets",
    "Total_Backward_Packets",
    "Flow_Bytes/s",
    "Flow_Packets/s",
    "Fwd_Packet_Length_Max",
    "Bwd_Packet_Length_Max",
    "Flow_IAT_Mean",
    "Fwd_IAT_Mean",
    "Active_Mean",
    "Idle_Mean",
]

FEATURE_ALIASES: Dict[str, List[str]] = {
    "Flow_Duration": ["Flow_Duration", "Flow Duration", "flow_duration"],
    "Total_Fwd_Packets": ["Total_Fwd_Packets", "Tot Fwd Pkts", "tot_fwd_pkts"],
    "Total_Backward_Packets": ["Total_Backward_Packets", "Tot Bwd Pkts", "tot_bwd_pkts"],
    "Flow_Bytes/s": ["Flow_Bytes/s", "Flow_Bytes_s", "Flow Byts/s", "flow_byts/s"],
    "Flow_Packets/s": ["Flow_Packets/s", "Flow_Packets_s", "Flow Pkts/s", "flow_pkts/s"],
    "Fwd_Packet_Length_Max": ["Fwd_Packet_Length_Max", "Fwd Pkt Len Max", "fwd_pkt_len_max"],
    "Bwd_Packet_Length_Max": ["Bwd_Packet_Length_Max", "Bwd Pkt Len Max", "bwd_pkt_len_max"],
    "Flow_IAT_Mean": ["Flow_IAT_Mean", "Flow IAT Mean", "flow_iat_mean"],
    "Fwd_IAT_Mean": ["Fwd_IAT_Mean", "Fwd IAT Mean", "fwd_iat_mean"],
    "Active_Mean": ["Active_Mean", "Active Mean", "active_mean"],
    "Idle_Mean": ["Idle_Mean", "Idle Mean", "idle_mean"],
}

DEFAULT_THRESHOLDS: Dict[str, float] = {
    "global_attack_threshold": 0.65,
    "DDoS": 0.65,
    "PortScan": 0.60,
    "BruteForce": 0.65,
    "Bot": 0.65,
    "WebAttack": 0.70,
    "Infiltration": 0.70,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def extract_and_validate_features(
    flow_dict: Dict[str, Any],
    required_features: Optional[List[str]] = None,
) -> Tuple[Dict[str, float], List[str], List[str]]:
    """
    Resolve known aliases and validate every required numeric feature.
    Never fills missing features with zero.
    Returns: (validated_dict, missing_features, invalid_features)
    """
    req = required_features or REQUIRED_FLOW_FEATURES
    validated: Dict[str, float] = {}
    missing: List[str] = []
    invalid: List[str] = []

    for feat in req:
        aliases = FEATURE_ALIASES.get(feat, [feat])
        found_key = None
        for alias in aliases:
            if alias in flow_dict:
                found_key = alias
                break

        if found_key is None or flow_dict[found_key] is None or flow_dict[found_key] == "":
            missing.append(feat)
            continue

        raw_val = flow_dict[found_key]
        if isinstance(raw_val, bool):
            invalid.append(feat)
            continue
        try:
            num = float(raw_val)
        except (TypeError, ValueError):
            invalid.append(feat)
            continue

        if not math.isfinite(num):
            invalid.append(feat)
            continue

        validated[feat] = num

    return validated, missing, invalid


def compute_rf_tree_attribution(
    rf_model: Any,
    x_scaled: np.ndarray,
    feature_names: List[str],
    target_class_idx: int,
    max_trees: int = 30,
) -> List[Dict[str, Any]]:
    """
    Compute exact path-based feature contributions (Saabas method) across RandomForest estimators
    for a single sample x_scaled (shape: (1, n_features)).
    """
    estimators = getattr(rf_model, "estimators_", [])
    if not estimators:
        return []

    n_features = len(feature_names)
    total_contrib = np.zeros(n_features, dtype=float)
    sample_estimators = estimators[:max_trees]

    for est in sample_estimators:
        tree = est.tree_
        node_indicator = est.decision_path(x_scaled)
        node_index = node_indicator.indices[node_indicator.indptr[0] : node_indicator.indptr[1]]
        values = tree.value  # shape: (n_nodes, 1, n_classes)

        def _node_prob(nid: int) -> float:
            counts = values[nid][0]
            denom = float(counts.sum())
            if denom <= 0:
                return 0.0
            if target_class_idx < len(counts):
                return float(counts[target_class_idx] / denom)
            return 0.0

        for pos in range(len(node_index) - 1):
            curr_node = int(node_index[pos])
            next_node = int(node_index[pos + 1])
            feat_idx = int(tree.feature[curr_node])
            if 0 <= feat_idx < n_features:
                delta = _node_prob(next_node) - _node_prob(curr_node)
                total_contrib[feat_idx] += delta

    mean_contrib = total_contrib / float(len(sample_estimators))
    items = []
    for idx, feat in enumerate(feature_names):
        items.append(
            {
                "feature": feat,
                "contribution": round(float(mean_contrib[idx]), 4),
                "direction": "increases_attack_prob" if mean_contrib[idx] >= 0 else "decreases_attack_prob",
            }
        )
    items.sort(key=lambda item: abs(item["contribution"]), reverse=True)
    return items[:6]


class MLDetectorService:
    """
    Unified detector manager keeping a reproducible RandomForest baseline and an optional
    leakage-free Stacked Ensemble, with strict input validation, fail-closed error handling,
    feature attribution, and health/drift telemetry.
    """

    def __init__(self, model_dir: str = "models/"):
        self.model_dir = model_dir
        self.rf_model = None
        self.rf_scaler = None
        self.rf_label_encoder = None
        self.rf_features: List[str] = list(REQUIRED_FLOW_FEATURES)
        self.rf_version = "unavailable"
        self.rf_error: Optional[str] = None
        self.rf_metadata: Dict[str, Any] = {}

        # Optional leakage-free stacked ensemble (loaded when compatible artifacts exist)
        self.ensemble_models: Optional[Dict[str, Any]] = None
        self.ensemble_version = "unavailable"
        self.ensemble_error: Optional[str] = None
        self.ensemble_metadata: Dict[str, Any] = {}

        self.active_detector = "rf_baseline"
        self.thresholds: Dict[str, float] = dict(DEFAULT_THRESHOLDS)

        # Health & drift tracking
        self.total_predictions = 0
        self.failed_predictions = 0
        self.missing_feature_requests = 0
        self.last_event_time: Optional[str] = None
        self.latencies_ms: deque = deque(maxlen=500)
        self.recent_feature_window: deque = deque(maxlen=200)
        self.reference_stats: Dict[str, Dict[str, float]] = {}

    def load(self) -> Dict[str, Any]:
        self._load_rf_baseline()
        self._load_ensemble_if_compatible()
        if self.ensemble_models is not None:
            self.active_detector = "stacked_ensemble"
        elif self.rf_model is not None:
            self.active_detector = "rf_baseline"
        else:
            self.active_detector = "unavailable"
        return self.get_health_summary()

    def _load_rf_baseline(self) -> None:
        self.rf_model = None
        self.rf_error = None
        rf_path = os.path.join(self.model_dir, "rf_model.pkl")
        scaler_path = os.path.join(self.model_dir, "scaler.pkl")
        le_path = os.path.join(self.model_dir, "label_encoder.pkl")
        feat_path = os.path.join(self.model_dir, "features.pkl")
        meta_path = os.path.join(self.model_dir, "rf_metadata.json")

        for p in (rf_path, scaler_path, le_path, feat_path):
            if not os.path.exists(p):
                self.rf_error = f"Missing RandomForest artifact: {p}"
                self.rf_version = "unavailable"
                return

        try:
            self.rf_model = joblib.load(rf_path)
            self.rf_scaler = joblib.load(scaler_path)
            self.rf_label_encoder = joblib.load(le_path)
            self.rf_features = list(joblib.load(feat_path))
            # Smoke check compatibility (catches sklearn pickle Tree ABI mismatch immediately)
            dummy = np.zeros((1, len(self.rf_features)), dtype=float)
            _ = self.rf_model.predict_proba(self.rf_scaler.transform(dummy))
            self.rf_version = "rf_baseline_v1"
            if os.path.exists(meta_path):
                with open(meta_path, "r", encoding="utf-8") as f:
                    self.rf_metadata = json.load(f)
                self.rf_version = self.rf_metadata.get("version", self.rf_version)
                if isinstance(self.rf_metadata.get("reference_stats"), dict):
                    self.reference_stats = self.rf_metadata["reference_stats"]
        except Exception as exc:
            logger.error("RandomForest load/verification failed: %s", exc)
            self.rf_model = None
            self.rf_scaler = None
            self.rf_label_encoder = None
            self.rf_version = "unavailable"
            self.rf_error = f"RandomForest incompatible or corrupt: {exc}"

    def _load_ensemble_if_compatible(self) -> None:
        self.ensemble_models = None
        self.ensemble_error = None
        meta_path = os.path.join(self.model_dir, "ensemble_v2_metadata.json")
        bundle_path = os.path.join(self.model_dir, "ensemble_v2_bundle.joblib")
        if os.path.exists(bundle_path):
            try:
                bundle = joblib.load(bundle_path)
                dummy = np.zeros((1, len(bundle["features"])), dtype=float)
                scaled = bundle["scaler"].transform(dummy)
                xgb_p = bundle["xgboost"].predict_proba(scaled)
                lgb_p = bundle["lightgbm"].predict_proba(scaled)
                rf_p = bundle["random_forest"].predict_proba(scaled)
                _ = bundle["meta_classifier"].predict_proba(np.hstack([xgb_p, lgb_p, rf_p]))
                self.ensemble_models = bundle
                self.ensemble_version = bundle.get("version", "stacked_ensemble_v2")
                if os.path.exists(meta_path):
                    with open(meta_path, "r", encoding="utf-8") as f:
                        self.ensemble_metadata = json.load(f)
                if not self.reference_stats and isinstance(bundle.get("reference_stats"), dict):
                    self.reference_stats = bundle["reference_stats"]
                return
            except Exception as exc:
                self.ensemble_error = f"Ensemble v2 failed verification: {exc}"
                self.ensemble_models = None
                self.ensemble_version = "unavailable"
                return

        self.ensemble_version = "unavailable"
        self.ensemble_error = (
            "Leakage-free stacked ensemble bundle not trained yet (or legacy randomforest_base_model.pkl missing). "
            "Run clean training pipeline or use rf_baseline."
        )

    def set_thresholds(self, thresholds: Optional[Dict[str, float]]) -> None:
        if not thresholds:
            return
        for k, v in thresholds.items():
            try:
                self.thresholds[k] = max(0.05, min(0.99, float(v)))
            except (TypeError, ValueError):
                continue

    def predict(
        self,
        flow_dict: Dict[str, Any],
        detector_mode: Optional[str] = None,
        threshold_override: Optional[float] = None,
        per_class_thresholds: Optional[Dict[str, float]] = None,
    ) -> Dict[str, Any]:
        """
        Validate features and run prediction with explicit status & attribution.
        Never silently fills missing features with 0 and never returns BENIGN on error/unavailable.
        """
        t0 = time.perf_counter()
        self.total_predictions += 1
        self.last_event_time = utc_now_iso()

        chosen = detector_mode or self.active_detector
        if chosen == "stacked_ensemble" and self.ensemble_models is None:
            self.failed_predictions += 1
            return {
                "prediction_status": "unavailable",
                "label": "DETECTOR_UNAVAILABLE",
                "is_attack": None,
                "confidence": None,
                "risk_score": None,
                "severity": "UNKNOWN",
                "detector_name": "stacked_ensemble",
                "detector_version": self.ensemble_version,
                "error": self.ensemble_error or "Stacked ensemble unavailable",
                "missing_features": [],
                "invalid_features": [],
                "feature_attribution": [],
                "attribution_method": "none",
                "processing_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        if chosen == "rf_baseline" and self.rf_model is None:
            self.failed_predictions += 1
            return {
                "prediction_status": "unavailable",
                "label": "DETECTOR_UNAVAILABLE",
                "is_attack": None,
                "confidence": None,
                "risk_score": None,
                "severity": "UNKNOWN",
                "detector_name": "rf_baseline",
                "detector_version": self.rf_version,
                "error": self.rf_error or "RandomForest baseline unavailable",
                "missing_features": [],
                "invalid_features": [],
                "feature_attribution": [],
                "attribution_method": "none",
                "processing_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        if chosen == "unavailable" or (self.rf_model is None and self.ensemble_models is None):
            self.failed_predictions += 1
            return {
                "prediction_status": "unavailable",
                "label": "DETECTOR_UNAVAILABLE",
                "is_attack": None,
                "confidence": None,
                "risk_score": None,
                "severity": "UNKNOWN",
                "detector_name": chosen,
                "detector_version": "unavailable",
                "error": self.rf_error or self.ensemble_error or "No trained ML model is loaded",
                "missing_features": [],
                "invalid_features": [],
                "feature_attribution": [],
                "attribution_method": "none",
                "processing_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        req_features = (
            self.ensemble_models["features"]
            if chosen == "stacked_ensemble" and self.ensemble_models is not None
            else self.rf_features
        )

        validated, missing, invalid = extract_and_validate_features(flow_dict, req_features)
        if missing or invalid:
            self.failed_predictions += 1
            if missing:
                self.missing_feature_requests += 1
            return {
                "prediction_status": "invalid_input",
                "label": "INVALID_INPUT",
                "is_attack": None,
                "confidence": None,
                "risk_score": None,
                "severity": "UNKNOWN",
                "detector_name": chosen,
                "detector_version": self.ensemble_version if chosen == "stacked_ensemble" else self.rf_version,
                "error": f"Required flow features missing ({missing}) or invalid ({invalid})",
                "missing_features": missing,
                "invalid_features": invalid,
                "feature_attribution": [],
                "attribution_method": "none",
                "processing_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        # Track feature sample for distribution drift monitoring
        self.recent_feature_window.append(validated)

        x_raw = np.array([[validated[f] for f in req_features]], dtype=float)
        thresh_map = per_class_thresholds or self.thresholds

        try:
            if chosen == "stacked_ensemble" and self.ensemble_models is not None:
                bundle = self.ensemble_models
                x_scaled = bundle["scaler"].transform(x_raw)
                xgb_p = bundle["xgboost"].predict_proba(x_scaled)
                lgb_p = bundle["lightgbm"].predict_proba(x_scaled)
                rf_p = bundle["random_forest"].predict_proba(x_scaled)
                meta_x = np.hstack([xgb_p, lgb_p, rf_p])
                proba = bundle["meta_classifier"].predict_proba(meta_x)[0]
                le = bundle["label_encoder"]
                classes = list(le.classes_)
                pred_idx = int(np.argmax(proba))
                raw_label = str(classes[pred_idx])
                confidence = float(proba[pred_idx])

                # Also check non-benign max probability against threshold when evaluating
                benign_indices = [i for i, c in enumerate(classes) if str(c).upper() == "BENIGN"]
                benign_idx = benign_indices[0] if benign_indices else None
                attack_prob = float(1.0 - proba[benign_idx]) if benign_idx is not None else confidence

                eff_threshold = (
                    float(threshold_override)
                    if threshold_override is not None
                    else float(thresh_map.get(raw_label, thresh_map.get("global_attack_threshold", 0.65)))
                )

                is_zero_day = False
                if raw_label.upper() == "BENIGN":
                    # Check if aggregate non-benign probability exceeds override threshold
                    if threshold_override is not None and attack_prob >= eff_threshold and len(classes) > 1:
                        non_benign = [(i, proba[i]) for i in range(len(classes)) if i != benign_idx]
                        best_atk_idx, best_atk_p = max(non_benign, key=lambda x: x[1])
                        final_label = str(classes[best_atk_idx])
                        confidence = float(best_atk_p)
                        is_attack = True
                        pred_idx = best_atk_idx
                    else:
                        iso = bundle.get("isolation_forest")
                        if iso is not None and int(iso.predict(x_scaled)[0]) == -1:
                            iso_score = float(iso.decision_function(x_scaled)[0])
                            zd_conf = float(min(0.99, max(0.5, abs(iso_score) + 0.55)))
                            if zd_conf >= 0.85:
                                final_label = "ZERO-DAY_ANOMALY"
                                is_attack = True
                                is_zero_day = True
                                confidence = zd_conf
                            else:
                                final_label = "BENIGN"
                                is_attack = False
                        else:
                            final_label = "BENIGN"
                            is_attack = False
                else:
                    if confidence >= eff_threshold:
                        final_label = raw_label
                        is_attack = True
                    else:
                        final_label = "BENIGN"
                        is_attack = False

                attribution = compute_rf_tree_attribution(
                    bundle["random_forest"], x_scaled, req_features, pred_idx
                )
                base_votes = {
                    "xgboost": str(classes[int(np.argmax(xgb_p[0]))]),
                    "lightgbm": str(classes[int(np.argmax(lgb_p[0]))]),
                    "random_forest": str(classes[int(np.argmax(rf_p[0]))]),
                }
                detector_version = self.ensemble_version
                attribution_method = "tree_path_attribution"
            else:
                x_scaled = self.rf_scaler.transform(x_raw)
                proba = self.rf_model.predict_proba(x_scaled)[0]
                classes = list(self.rf_label_encoder.classes_)
                pred_idx = int(np.argmax(proba))
                raw_label = str(classes[pred_idx])
                confidence = float(proba[pred_idx])

                benign_indices = [i for i, c in enumerate(classes) if str(c).upper() == "BENIGN"]
                benign_idx = benign_indices[0] if benign_indices else None
                attack_prob = float(1.0 - proba[benign_idx]) if benign_idx is not None else confidence
                eff_threshold = (
                    float(threshold_override)
                    if threshold_override is not None
                    else float(thresh_map.get(raw_label, thresh_map.get("global_attack_threshold", 0.65)))
                )

                is_zero_day = False
                if raw_label.upper() == "BENIGN":
                    if threshold_override is not None and attack_prob >= eff_threshold and len(classes) > 1:
                        non_benign = [(i, proba[i]) for i in range(len(classes)) if i != benign_idx]
                        best_atk_idx, best_atk_p = max(non_benign, key=lambda x: x[1])
                        final_label = str(classes[best_atk_idx])
                        confidence = float(best_atk_p)
                        is_attack = True
                        pred_idx = best_atk_idx
                    else:
                        final_label = "BENIGN"
                        is_attack = False
                else:
                    if confidence >= eff_threshold:
                        final_label = raw_label
                        is_attack = True
                    else:
                        final_label = "BENIGN"
                        is_attack = False

                attribution = compute_rf_tree_attribution(
                    self.rf_model, x_scaled, req_features, pred_idx
                )
                base_votes = {"random_forest": raw_label}
                detector_version = self.rf_version
                attribution_method = "tree_path_attribution"

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self.latencies_ms.append(latency_ms)

            risk_score = int(round(confidence * 100)) if is_attack else int(round((1.0 - confidence) * 30))
            severity = "HIGH" if risk_score >= 75 else "MEDIUM" if risk_score >= 45 else "LOW"

            return {
                "prediction_status": "ok",
                "label": final_label,
                "raw_model_label": raw_label,
                "is_attack": is_attack,
                "confidence": round(confidence, 4),
                "attack_probability": round(attack_prob, 4),
                "threshold_used": round(eff_threshold, 4),
                "risk_score": risk_score,
                "severity": severity,
                "zero_day_flag": is_zero_day,
                "detector_name": chosen,
                "detector_version": detector_version,
                "base_model_votes": base_votes,
                "feature_attribution": attribution,
                "attribution_method": attribution_method,
                "missing_features": [],
                "invalid_features": [],
                "validated_features": validated,
                "processing_time_ms": latency_ms,
            }
        except Exception as exc:
            self.failed_predictions += 1
            logger.error("Inference error (%s): %s", chosen, exc)
            return {
                "prediction_status": "error",
                "label": "PREDICTION_ERROR",
                "is_attack": None,
                "confidence": None,
                "risk_score": None,
                "severity": "UNKNOWN",
                "detector_name": chosen,
                "detector_version": self.ensemble_version if chosen == "stacked_ensemble" else self.rf_version,
                "error": str(exc),
                "missing_features": [],
                "invalid_features": [],
                "feature_attribution": [],
                "attribution_method": "none",
                "processing_time_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

    def compute_feature_drift(self) -> Dict[str, Any]:
        """Compare recent feature means against saved training reference statistics."""
        if not self.reference_stats or len(self.recent_feature_window) == 0:
            return {
                "status": "insufficient_data",
                "sample_count": len(self.recent_feature_window),
                "reference_available": bool(self.reference_stats),
                "features": {},
            }

        features_drift: Dict[str, Any] = {}
        max_z = 0.0
        for feat, ref in self.reference_stats.items():
            vals = [row[feat] for row in self.recent_feature_window if feat in row]
            if not vals:
                continue
            recent_mean = float(np.mean(vals))
            recent_std = float(np.std(vals))
            ref_mean = float(ref.get("mean", 0.0))
            ref_std = float(ref.get("std", 1.0))
            z_shift = abs(recent_mean - ref_mean) / max(ref_std, 1e-6)
            max_z = max(max_z, z_shift)
            features_drift[feat] = {
                "reference_mean": round(ref_mean, 3),
                "reference_std": round(ref_std, 3),
                "recent_mean": round(recent_mean, 3),
                "recent_std": round(recent_std, 3),
                "z_shift": round(z_shift, 3),
                "drifted": z_shift > 2.0,
            }

        return {
            "status": "drift_detected" if max_z > 2.0 else "stable",
            "sample_count": len(self.recent_feature_window),
            "reference_available": True,
            "max_z_shift": round(max_z, 3),
            "features": features_drift,
        }

    def get_health_summary(self) -> Dict[str, Any]:
        avg_latency = round(float(np.mean(self.latencies_ms)), 3) if self.latencies_ms else 0.0
        p95_latency = round(float(np.percentile(self.latencies_ms, 95)), 3) if self.latencies_ms else 0.0
        missing_rate = (
            round(self.missing_feature_requests / self.total_predictions, 4)
            if self.total_predictions > 0
            else 0.0
        )

        detectors = [
            {
                "detector_name": "rf_baseline",
                "model_version": self.rf_version,
                "status": "ready" if self.rf_model is not None else "unavailable",
                "error": self.rf_error,
                "features": self.rf_features,
            },
            {
                "detector_name": "stacked_ensemble",
                "model_version": self.ensemble_version,
                "status": "ready" if self.ensemble_models is not None else "unavailable",
                "error": self.ensemble_error,
                "features": (
                    self.ensemble_models["features"]
                    if self.ensemble_models is not None
                    else REQUIRED_FLOW_FEATURES
                ),
            },
        ]

        overall_status = "ready" if self.active_detector != "unavailable" else "unavailable"
        if overall_status == "ready" and self.ensemble_models is None:
            overall_status = "degraded"  # RF baseline ready, ensemble unavailable

        return {
            "status": overall_status,
            "active_detector": self.active_detector,
            "model_version": (
                self.ensemble_version
                if self.active_detector == "stacked_ensemble"
                else self.rf_version
            ),
            "last_event_time": self.last_event_time,
            "inference_latency_ms": avg_latency,
            "p95_latency_ms": p95_latency,
            "missing_feature_rate": missing_rate,
            "failed_predictions": self.failed_predictions,
            "total_predictions": self.total_predictions,
            "thresholds": dict(self.thresholds),
            "feature_drift": self.compute_feature_drift(),
            "detectors": detectors,
        }


ml_detector = MLDetectorService()
