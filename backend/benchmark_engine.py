import json
import uuid
from datetime import datetime, timezone
from statistics import median
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from correlation import parse_utc
from database import BenchmarkRun, utc_now_iso
from importers import normalize_timestamp
from ml_detector import ml_detector
from replay_engine import evaluate_recorded_event, get_scenario


VALID_FUSION_POLICIES = {"union", "corroborated_or_high_conf", "weighted_score"}


def _correlate_alerts_for_benchmark(
    alerts: List[Dict[str, Any]],
    window_seconds: int = 300,
) -> List[Dict[str, Any]]:
    """
    Consistent incident-grouping rule across all 3 benchmark modes:
    group alert records sharing target IP (dst_ip or src_ip) or flow_id within window_seconds.
    """
    ordered = sorted(alerts, key=lambda a: a["timestamp"])
    incidents: List[Dict[str, Any]] = []

    for alert in ordered:
        al_ts = parse_utc(alert["timestamp"])
        al_ips = {ip for ip in (alert.get("dst_ip"), alert.get("src_ip")) if ip}
        al_flow = alert.get("flow_id")

        matched = None
        for inc in incidents:
            first_ts = parse_utc(inc["first_seen"])
            last_ts = parse_utc(inc["last_seen"])
            if (al_ts - last_ts).total_seconds() > window_seconds or (first_ts - al_ts).total_seconds() > window_seconds:
                continue
            if al_flow and al_flow in inc["flow_ids"]:
                matched = inc
                break
            if al_ips & inc["ips"]:
                matched = inc
                break

        if matched is None:
            matched = {
                "temp_id": f"BM-INC-{len(incidents) + 1:03d}",
                "first_seen": alert["timestamp"],
                "last_seen": alert["timestamp"],
                "ips": set(al_ips),
                "target_ip": alert.get("dst_ip") or alert.get("src_ip"),
                "flow_ids": {al_flow} if al_flow else set(),
                "alerts": [],
                "detectors": set(),
            }
            incidents.append(matched)

        matched["alerts"].append(alert)
        matched["ips"].update(al_ips)
        if al_flow:
            matched["flow_ids"].add(al_flow)
        if alert["timestamp"] < matched["first_seen"]:
            matched["first_seen"] = alert["timestamp"]
        if alert["timestamp"] > matched["last_seen"]:
            matched["last_seen"] = alert["timestamp"]
        matched["detectors"].add(alert["detector_bucket"])

    for inc in incidents:
        inc["detectors"] = sorted(inc["detectors"])
        inc["agreed"] = ("suricata" in inc["detectors"]) and ("ml" in inc["detectors"])
    return incidents


def _apply_fusion_policy(
    suricata_alerts: List[Dict[str, Any]],
    ml_alerts: List[Dict[str, Any]],
    fusion_policy: str,
    ml_threshold: float,
    high_conf_threshold: float = 0.85,
    weighted_threshold: float = 0.60,
    rule_weight: float = 0.45,
    ml_weight: float = 0.55,
) -> List[Dict[str, Any]]:
    """
    Explainable fusion policy combining Suricata signature alerts and ML flow predictions.
    """
    if fusion_policy not in VALID_FUSION_POLICIES:
        raise ValueError(f"Unsupported fusion_policy '{fusion_policy}'. Choose from {sorted(VALID_FUSION_POLICIES)}.")

    if fusion_policy == "union":
        return suricata_alerts + ml_alerts

    # Correlate within 300s/flow to check agreement for corroborated/weighted policies
    combined = suricata_alerts + ml_alerts
    grouped = _correlate_alerts_for_benchmark(combined, window_seconds=300)
    kept: List[Dict[str, Any]] = []

    for grp in grouped:
        has_suricata = "suricata" in grp["detectors"]
        has_ml = "ml" in grp["detectors"]
        max_sur_sev = max((a.get("risk_score", 0) / 100.0 for a in grp["alerts"] if a["detector_bucket"] == "suricata"), default=0.0)
        max_ml_conf = max((float(a.get("confidence") or 0.0) for a in grp["alerts"] if a["detector_bucket"] == "ml"), default=0.0)

        if fusion_policy == "corroborated_or_high_conf":
            # Accept if both agree, OR high-severity rule (>=0.80), OR high-confidence ML (>=high_conf_threshold)
            passes = (has_suricata and has_ml) or (max_sur_sev >= 0.80) or (max_ml_conf >= high_conf_threshold)
            rule_desc = f"corroborated={has_suricata and has_ml}, max_rule={max_sur_sev:.2f}, max_ml={max_ml_conf:.2f}"
        else:  # weighted_score
            score = rule_weight * max_sur_sev + ml_weight * max_ml_conf
            passes = score >= weighted_threshold
            rule_desc = f"weighted_score={score:.3f} >= {weighted_threshold:.2f}"

        if passes:
            for a in grp["alerts"]:
                a_copy = dict(a)
                a_copy["fusion_decision"] = rule_desc
                kept.append(a_copy)

    return kept


def _score_mode(
    mode_name: str,
    alerts: List[Dict[str, Any]],
    gt_incidents: List[Dict[str, Any]],
    monitored_hours: float,
    correlation_window_sec: int,
    match_tolerance_sec: int = 300,
) -> Dict[str, Any]:
    pred_incidents = _correlate_alerts_for_benchmark(alerts, window_seconds=correlation_window_sec)

    matched_gt_ids = set()
    matched_pred_indices = set()
    ttd_seconds: List[float] = []
    per_gt_details: List[Dict[str, Any]] = []

    for gt in gt_incidents:
        gt_onset = parse_utc(normalize_timestamp(gt["onset_timestamp"]))
        gt_end = parse_utc(normalize_timestamp(gt["end_timestamp"]))
        gt_ip = gt["target_ip"]

        matching_preds = []
        for idx, pred in enumerate(pred_incidents):
            if gt_ip not in pred["ips"]:
                continue
            p_first = parse_utc(pred["first_seen"])
            p_last = parse_utc(pred["last_seen"])
            # Overlap with [onset - 60s, end + match_tolerance_sec]
            if p_last >= gt_onset and (p_first - gt_end).total_seconds() <= match_tolerance_sec:
                matching_preds.append((idx, pred))

        if matching_preds:
            matched_gt_ids.add(gt["gt_id"])
            for idx, _ in matching_preds:
                matched_pred_indices.add(idx)

            earliest_alert_ts = min(
                parse_utc(a["timestamp"])
                for _, p in matching_preds
                for a in p["alerts"]
            )
            ttd = max(0.0, (earliest_alert_ts - gt_onset).total_seconds())
            ttd_seconds.append(round(ttd, 2))
            contributing = sorted({d for _, p in matching_preds for d in p["detectors"]})
            agreed = ("suricata" in contributing) and ("ml" in contributing)
            per_gt_details.append({
                "gt_id": gt["gt_id"],
                "attack_class": gt["attack_class"],
                "target_ip": gt_ip,
                "description": gt.get("description"),
                "detected": True,
                "ttd_seconds": round(ttd, 2),
                "contributing_detectors": contributing,
                "detectors_agreed": agreed,
            })
        else:
            per_gt_details.append({
                "gt_id": gt["gt_id"],
                "attack_class": gt["attack_class"],
                "target_ip": gt_ip,
                "description": gt.get("description"),
                "detected": False,
                "ttd_seconds": None,
                "contributing_detectors": [],
                "detectors_agreed": False,
            })

    tp = len(matched_gt_ids)
    fn = len(gt_incidents) - tp
    fp = len(pred_incidents) - len(matched_pred_indices)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    false_alerts_per_hour = fp / max(monitored_hours, 1e-6)

    missed_ids = [d["gt_id"] for d in per_gt_details if not d["detected"]]
    ttd_summary = {
        "detected_incident_count": len(ttd_seconds),
        "missed_incident_count": len(missed_ids),
        "missed_incident_ids": missed_ids,
        "min_seconds": min(ttd_seconds) if ttd_seconds else None,
        "mean_seconds": round(sum(ttd_seconds) / len(ttd_seconds), 2) if ttd_seconds else None,
        "median_seconds": round(median(ttd_seconds), 2) if ttd_seconds else None,
        "max_seconds": max(ttd_seconds) if ttd_seconds else None,
    }

    # Per-class incident recall/support (explicitly mark small-sample classes)
    class_buckets: Dict[str, Dict[str, Any]] = {}
    for d in per_gt_details:
        cls = d["attack_class"]
        b = class_buckets.setdefault(cls, {"support": 0, "detected": 0, "missed": 0})
        b["support"] += 1
        if d["detected"]:
            b["detected"] += 1
        else:
            b["missed"] += 1
    for cls, b in class_buckets.items():
        b["recall"] = round(b["detected"] / b["support"], 4) if b["support"] > 0 else 0.0
        b["sample_size_warning"] = (
            f"Only {b['support']} labeled incident(s); insufficient sample size for statistical confidence."
            if b["support"] < 2
            else None
        )

    false_positive_examples = [
        {
            "temp_id": p["temp_id"],
            "target_ip": p["target_ip"],
            "first_seen": p["first_seen"],
            "detectors": p["detectors"],
            "labels": [a.get("raw_label") for a in p["alerts"]],
        }
        for idx, p in enumerate(pred_incidents)
        if idx not in matched_pred_indices
    ]

    return {
        "mode": mode_name,
        "incident_tp": tp,
        "incident_fp": fp,
        "incident_fn": fn,
        "predicted_incident_count": len(pred_incidents),
        "ground_truth_incident_count": len(gt_incidents),
        "incident_precision": round(precision, 4),
        "incident_recall": round(recall, 4),
        "incident_f1": round(f1, 4),
        "false_alerts_per_monitored_hour": round(false_alerts_per_hour, 2),
        "time_to_detect": ttd_summary,
        "per_class": class_buckets,
        "incident_details": per_gt_details,
        "false_positive_examples": false_positive_examples,
    }


def run_hybrid_benchmark(
    db: Session,
    *,
    scenario_id: str = "hybrid_eval_campus",
    detector_mode: Optional[str] = None,
    ml_threshold: float = 0.65,
    fusion_policy: str = "union",
    correlation_window_sec: int = 300,
    created_by: Optional[str] = None,
) -> Dict[str, Any]:
    scenario = get_scenario(scenario_id)
    if not scenario:
        raise ValueError(f"Unknown scenario '{scenario_id}'")

    chosen_ml = detector_mode or ml_detector.active_detector
    if chosen_ml == "unavailable" or (chosen_ml == "rf_baseline" and ml_detector.rf_model is None):
        raise RuntimeError("ML detector is unavailable; cannot execute ML/Hybrid benchmark.")
    if chosen_ml == "stacked_ensemble" and ml_detector.ensemble_models is None:
        chosen_ml = "rf_baseline"

    suricata_alerts: List[Dict[str, Any]] = []
    ml_alerts: List[Dict[str, Any]] = []
    rf_baseline_alerts: List[Dict[str, Any]] = []

    for rec in sorted(scenario.get("events", []), key=lambda r: normalize_timestamp(r["timestamp"])):
        rtype = rec.get("record_type", "flow").lower()
        if rtype == "suricata":
            ev = evaluate_recorded_event(rec, scenario_id=scenario_id, stream_mode="replay")
            ev["detector_bucket"] = "suricata"
            suricata_alerts.append(ev)
        elif rtype == "flow":
            ev_ml = evaluate_recorded_event(
                rec,
                scenario_id=scenario_id,
                stream_mode="replay",
                detector_mode=chosen_ml,
                threshold_override=ml_threshold,
            )
            if ev_ml.get("is_attack"):
                ev_ml["detector_bucket"] = "ml"
                ml_alerts.append(ev_ml)

            if ml_detector.rf_model is not None:
                ev_rf = evaluate_recorded_event(
                    rec,
                    scenario_id=scenario_id,
                    stream_mode="replay",
                    detector_mode="rf_baseline",
                    threshold_override=ml_threshold,
                )
                if ev_rf.get("is_attack"):
                    ev_rf["detector_bucket"] = "ml"
                    rf_baseline_alerts.append(ev_rf)

    hybrid_alerts = _apply_fusion_policy(
        suricata_alerts,
        ml_alerts,
        fusion_policy=fusion_policy,
        ml_threshold=ml_threshold,
    )

    gt_incidents = scenario.get("ground_truth_incidents", [])
    monitored_hours = float(scenario.get("monitored_hours", 1.0))

    res_suricata = _score_mode("suricata_only", suricata_alerts, gt_incidents, monitored_hours, correlation_window_sec)
    res_ml = _score_mode("ml_only", ml_alerts, gt_incidents, monitored_hours, correlation_window_sec)
    res_hybrid = _score_mode("hybrid", hybrid_alerts, gt_incidents, monitored_hours, correlation_window_sec)
    res_rf = (
        _score_mode("rf_baseline_only", rf_baseline_alerts, gt_incidents, monitored_hours, correlation_window_sec)
        if ml_detector.rf_model is not None
        else None
    )

    # Categorize each GT incident into both / suricata_only / ml_only / neither
    s_map = {d["gt_id"]: d for d in res_suricata["incident_details"]}
    m_map = {d["gt_id"]: d for d in res_ml["incident_details"]}
    examples = {
        "detected_by_both": [],
        "suricata_only": [],
        "ml_only": [],
        "detected_by_neither": [],
    }
    for gt in gt_incidents:
        gid = gt["gt_id"]
        in_s = s_map[gid]["detected"]
        in_m = m_map[gid]["detected"]
        item = {
            "gt_id": gid,
            "attack_class": gt["attack_class"],
            "target_ip": gt["target_ip"],
            "description": gt.get("description"),
            "suricata_detected": in_s,
            "ml_detected": in_m,
            "suricata_ttd_sec": s_map[gid]["ttd_seconds"],
            "ml_ttd_sec": m_map[gid]["ttd_seconds"],
        }
        if in_s and in_m:
            examples["detected_by_both"].append(item)
        elif in_s and not in_m:
            examples["suricata_only"].append(item)
        elif in_m and not in_s:
            examples["ml_only"].append(item)
        else:
            examples["detected_by_neither"].append(item)

    detector_versions = {
        "suricata": "suricata-eve-1.0 (recorded fixture)",
        "ml_active": {
            "name": chosen_ml,
            "version": ml_detector.ensemble_version if chosen_ml == "stacked_ensemble" else ml_detector.rf_version,
        },
        "rf_baseline": ml_detector.rf_version,
    }
    matching_settings = {
        "correlation_window_sec": correlation_window_sec,
        "match_tolerance_sec": 300,
        "monitored_hours": monitored_hours,
        "matching_rule": "target_ip overlap AND alert interval overlapping labeled incident window",
    }
    fusion_cfg = {
        "policy": fusion_policy,
        "ml_threshold": ml_threshold,
    }
    limitations = [
        "Scenario uses recorded synthetic traffic fixtures (is_synthetic_demo=true) rather than live campus PCAP capture.",
        "Per-class incident counts are small (1 incident per attack class in hybrid_eval_campus), so per-class recall has wide variance.",
        "Training CSVs (CICIDS2017.csv / CSE-CIC-IDS2018.csv) are synthetic uniform intervals; real packet jitter may lower ML precision.",
    ]

    metrics_payload = {
        "suricata_only": res_suricata,
        "ml_only": res_ml,
        "hybrid": res_hybrid,
        "rf_baseline_only": res_rf,
        "outcome_examples": examples,
        "ml_delta_vs_suricata": {
            "recall_gain": round(res_hybrid["incident_recall"] - res_suricata["incident_recall"], 4),
            "precision_delta": round(res_hybrid["incident_precision"] - res_suricata["incident_precision"], 4),
            "additional_incidents_caught_by_ml": [e["gt_id"] for e in examples["ml_only"]],
        },
    }

    run_uid = f"BM-{uuid.uuid4().hex[:10].upper()}"
    row = BenchmarkRun(
        run_uid=run_uid,
        dataset_id=scenario.get("scenario_id"),
        scenario_id=scenario_id,
        detector_versions_json=json.dumps(detector_versions),
        thresholds_json=json.dumps({"ml_threshold": ml_threshold}),
        fusion_policy_json=json.dumps(fusion_cfg),
        matching_settings_json=json.dumps(matching_settings),
        metrics_json=json.dumps(metrics_payload),
        limitations_json=json.dumps(limitations),
        is_synthetic_demo=bool(scenario.get("is_synthetic_demo", True)),
        created_by=created_by,
        created_at=utc_now_iso(),
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    return serialize_benchmark_run(row)


def serialize_benchmark_run(row: BenchmarkRun) -> Dict[str, Any]:
    return {
        "id": row.id,
        "run_uid": row.run_uid,
        "dataset_id": row.dataset_id,
        "scenario_id": row.scenario_id,
        "detector_versions": json.loads(row.detector_versions_json or "{}"),
        "thresholds": json.loads(row.thresholds_json or "{}"),
        "fusion_policy": json.loads(row.fusion_policy_json or "{}"),
        "matching_settings": json.loads(row.matching_settings_json or "{}"),
        "metrics": json.loads(row.metrics_json or "{}"),
        "limitations": json.loads(row.limitations_json or "[]"),
        "is_synthetic_demo": row.is_synthetic_demo,
        "created_by": row.created_by,
        "created_at": row.created_at,
    }
