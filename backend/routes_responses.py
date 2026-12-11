import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import CurrentUser, get_current_user, require_roles
from database import (
    AnalystFeedback,
    DetectorConfig,
    Incident,
    NetworkEvent,
    ResponseRecord,
    get_db,
    utc_now_iso,
)
from ml_detector import DEFAULT_THRESHOLDS, ml_detector

router = APIRouter(prefix="/api", tags=["responses", "feedback", "thresholds"])

VALID_ACTION_TYPES = {"quarantine_ip", "isolate_host", "rate_limit", "block_domain"}
VALID_VERDICTS = {"confirmed", "false_positive", "uncertain"}

SAVED_EVAL_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "saved_eval_set.json")


class ResponseProposalRequest(BaseModel):
    incident_id: Optional[int] = None
    action_type: str = Field(default="quarantine_ip")
    target_ip: str
    target_hostname: Optional[str] = None
    reason: str = Field(..., min_length=3, max_length=500)
    duration_minutes: int = Field(default=30, ge=5, le=1440)
    idempotency_key: Optional[str] = None


class ResponseDecisionRequest(BaseModel):
    decision: str  # approve | reject | simulate | release
    reason: Optional[str] = None


class EventFeedbackRequest(BaseModel):
    verdict: str
    note: Optional[str] = None


class ThresholdPreviewRequest(BaseModel):
    threshold: float = Field(..., ge=0.05, le=0.99)
    detector_mode: Optional[str] = None


class ThresholdSaveRequest(BaseModel):
    global_attack_threshold: float = Field(..., ge=0.05, le=0.99)
    per_class_thresholds: Optional[Dict[str, float]] = None


def _serialize_response(r: ResponseRecord) -> Dict[str, Any]:
    return {
        "id": r.id,
        "incident_id": r.incident_id,
        "idempotency_key": r.idempotency_key,
        "action_type": r.action_type,
        "target_ip": r.target_ip,
        "target_hostname": r.target_hostname,
        "status": r.status,
        "outcome_label": r.outcome_label,
        "is_simulated": r.is_simulated,
        "actor": r.actor,
        "reason": r.reason,
        "duration_minutes": r.duration_minutes,
        "expires_at": r.expires_at,
        "created_at": r.created_at,
        "updated_at": r.updated_at,
    }


def _get_agent():
    from main import agent
    return agent


@router.get("/responses")
def list_responses(
    incident_id: Optional[int] = None,
    status: Optional[str] = None,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ResponseRecord)
    if incident_id is not None:
        q = q.filter(ResponseRecord.incident_id == incident_id)
    if status:
        q = q.filter(ResponseRecord.status == status.lower())
    rows = q.order_by(ResponseRecord.created_at.desc(), ResponseRecord.id.desc()).limit(200).all()
    return {"responses": [_serialize_response(r) for r in rows], "count": len(rows)}


@router.post("/responses/propose", status_code=201)
def propose_response(
    req: ResponseProposalRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if req.action_type not in VALID_ACTION_TYPES:
        raise HTTPException(status_code=400, detail=f"action_type must be one of {sorted(VALID_ACTION_TYPES)}")

    target = req.target_ip.strip()
    if req.action_type != "block_domain":
        try:
            addr = ipaddress.ip_address(target)
            if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
                raise HTTPException(status_code=400, detail="Loopback/multicast/unspecified addresses cannot be contained")
            target = str(addr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="target_ip must be a valid IP address") from exc

    if req.incident_id is not None:
        inc = db.query(Incident).filter(Incident.id == req.incident_id).first()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")

    if req.idempotency_key:
        existing = db.query(ResponseRecord).filter(ResponseRecord.idempotency_key == req.idempotency_key).first()
        if existing:
            return {"deduplicated": True, "response": _serialize_response(existing)}

    # Guard against duplicate active proposals without an explicit idempotency key
    existing_active = (
        db.query(ResponseRecord)
        .filter(
            ResponseRecord.incident_id == req.incident_id,
            ResponseRecord.action_type == req.action_type,
            ResponseRecord.target_ip == target,
            ResponseRecord.status.in_(["proposed", "approved", "simulated"]),
        )
        .first()
    )
    if existing_active:
        return {"deduplicated": True, "response": _serialize_response(existing_active)}

    rec = ResponseRecord(
        incident_id=req.incident_id,
        idempotency_key=req.idempotency_key,
        action_type=req.action_type,
        target_ip=target,
        target_hostname=req.target_hostname,
        status="proposed",
        outcome_label="PROPOSED — Awaiting analyst approval (simulated workflow)",
        is_simulated=True,
        actor=current_user.email,
        reason=req.reason.strip(),
        duration_minutes=req.duration_minutes,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return {"deduplicated": False, "response": _serialize_response(rec)}


@router.post("/responses/{response_id}/decision")
def decide_response(
    response_id: int,
    req: ResponseDecisionRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    rec = db.query(ResponseRecord).filter(ResponseRecord.id == response_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Response record not found")

    dec = req.decision.strip().lower()
    if dec not in {"approve", "reject", "simulate", "release"}:
        raise HTTPException(status_code=400, detail="decision must be approve, reject, simulate, or release")

    if dec in {"approve", "simulate", "reject"} and (not req.reason or not req.reason.strip()):
        raise HTTPException(status_code=400, detail="A reason is required when approving, simulating, or rejecting a response")

    agent = _get_agent()

    # Safe repeated submissions (idempotent transitions)
    if dec in {"approve", "simulate"} and rec.status == "simulated":
        return {"deduplicated": True, "response": _serialize_response(rec)}
    if dec == "reject" and rec.status == "rejected":
        return {"deduplicated": True, "response": _serialize_response(rec)}
    if dec == "release" and rec.status == "released":
        return {"deduplicated": True, "response": _serialize_response(rec)}

    if rec.status in {"rejected", "released"} and dec in {"approve", "simulate"}:
        raise HTTPException(status_code=409, detail=f"Cannot approve response that is already '{rec.status}'")

    now_iso = utc_now_iso()
    if dec == "reject":
        rec.status = "rejected"
        rec.outcome_label = f"REJECTED by {current_user.email} — No containment simulated"
        rec.actor = current_user.email
        rec.reason = req.reason.strip()
        rec.updated_at = now_iso
    elif dec == "release":
        if rec.action_type in {"quarantine_ip", "isolate_host"}:
            agent.release_ip(rec.target_ip)
        rec.status = "released"
        rec.outcome_label = f"RELEASED by {current_user.email} — Removed from simulated IP Jail"
        rec.actor = current_user.email
        if req.reason and req.reason.strip():
            rec.reason = req.reason.strip()
        rec.updated_at = now_iso
    else:
        # approve or simulate -> transition cleanly through approved to simulated outcome (never touches host firewall)
        if rec.action_type in {"quarantine_ip", "isolate_host"}:
            try:
                agent._block_ip(
                    rec.target_ip,
                    duration_minutes=rec.duration_minutes,
                    reason=f"{req.reason.strip()} (Simulated via Incident #{rec.incident_id or 'N/A'})",
                    simulate_only=True,
                    allow_private_for_demo=True,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            exp = datetime.now(timezone.utc) + timedelta(minutes=rec.duration_minutes)
            rec.expires_at = exp.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        rec.status = "simulated"
        rec.is_simulated = True
        rec.actor = current_user.email
        rec.reason = req.reason.strip()
        rec.outcome_label = (
            f"SIMULATED_ONLY — Approved by {current_user.email}; recorded in simulated IP Jail "
            f"(host firewall unchanged)"
        )
        rec.updated_at = now_iso

    db.commit()
    db.refresh(rec)
    return {"deduplicated": False, "response": _serialize_response(rec)}


@router.post("/events/{event_id}/feedback", status_code=201)
def submit_event_feedback(
    event_id: int,
    req: EventFeedbackRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    verdict = req.verdict.strip().lower()
    if verdict not in VALID_VERDICTS:
        raise HTTPException(status_code=400, detail=f"verdict must be one of {sorted(VALID_VERDICTS)}")

    ev = db.query(NetworkEvent).filter(NetworkEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")

    # Stored strictly in AnalystFeedback table, separate from ground_truth_label
    fb = AnalystFeedback(
        event_id=ev.id,
        incident_id=ev.incident_id,
        analyst_email=current_user.email,
        verdict=verdict,
        note=req.note.strip() if req.note else None,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return {
        "feedback": {
            "id": fb.id,
            "event_id": fb.event_id,
            "incident_id": fb.incident_id,
            "analyst_email": fb.analyst_email,
            "verdict": fb.verdict,
            "note": fb.note,
            "created_at": fb.created_at,
        },
        "ground_truth_label_untouched": True,
    }


def _evaluate_saved_set_at_threshold(threshold: float, detector_mode: Optional[str] = None) -> Dict[str, Any]:
    with open(SAVED_EVAL_PATH, "r", encoding="utf-8") as f:
        eval_data = json.load(f)

    records = eval_data["records"]
    tp = fp = tn = fn = 0
    per_sample = []

    for rec in records:
        gt = rec["ground_truth"]
        gt_attack = gt.upper() != "BENIGN"
        res = ml_detector.predict(rec, detector_mode=detector_mode, threshold_override=threshold)
        if res["prediction_status"] != "ok":
            raise HTTPException(status_code=503, detail=f"Detector unavailable for preview: {res.get('error')}")
        pred_attack = bool(res["is_attack"])

        if gt_attack and pred_attack:
            tp += 1
        elif not gt_attack and pred_attack:
            fp += 1
        elif not gt_attack and not pred_attack:
            tn += 1
        else:
            fn += 1

        per_sample.append({
            "id": rec["id"],
            "ground_truth": gt,
            "predicted": res["label"],
            "attack_probability": res["attack_probability"],
            "flagged": pred_attack,
        })

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "dataset_id": eval_data["dataset_id"],
        "is_synthetic_demo": eval_data["is_synthetic_demo"],
        "threshold": round(threshold, 4),
        "sample_count": len(records),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "flagged_count": tp + fp,
        "samples": per_sample,
    }


@router.get("/thresholds")
def get_active_thresholds(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cfg = (
        db.query(DetectorConfig)
        .filter(DetectorConfig.is_active.is_(True), DetectorConfig.name == "default_ml")
        .first()
    )
    thresholds = json.loads(cfg.thresholds_json) if cfg else dict(ml_detector.thresholds)
    return {
        "thresholds": thresholds,
        "updated_by": cfg.updated_by if cfg else "default",
        "updated_at": cfg.updated_at if cfg else None,
    }


@router.post("/thresholds/preview")
def preview_threshold(
    req: ThresholdPreviewRequest,
    current_user: CurrentUser = Depends(get_current_user),
):
    """
    Compute local threshold impact on the saved evaluation set without modifying active detector config.
    """
    current_t = float(ml_detector.thresholds.get("global_attack_threshold", DEFAULT_THRESHOLDS["global_attack_threshold"]))
    baseline = _evaluate_saved_set_at_threshold(current_t, req.detector_mode)
    candidate = _evaluate_saved_set_at_threshold(req.threshold, req.detector_mode)
    return {
        "saved": False,
        "note": "Local preview only; active detector configuration was NOT modified.",
        "current_active": baseline,
        "preview": candidate,
        "delta": {
            "precision": round(candidate["precision"] - baseline["precision"], 4),
            "recall": round(candidate["recall"] - baseline["recall"], 4),
            "fp": candidate["fp"] - baseline["fp"],
            "fn": candidate["fn"] - baseline["fn"],
        },
    }


@router.post("/thresholds/save")
def save_threshold_config(
    req: ThresholdSaveRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    new_thresholds = dict(ml_detector.thresholds)
    new_thresholds["global_attack_threshold"] = round(req.global_attack_threshold, 4)
    if req.per_class_thresholds:
        for k, v in req.per_class_thresholds.items():
            new_thresholds[k] = max(0.05, min(0.99, float(v)))

    ml_detector.set_thresholds(new_thresholds)

    cfg = db.query(DetectorConfig).filter(DetectorConfig.name == "default_ml").first()
    if not cfg:
        cfg = DetectorConfig(
            name="default_ml",
            detector_type=ml_detector.active_detector,
            version=ml_detector.rf_version,
            thresholds_json=json.dumps(new_thresholds),
            fusion_policy_json="{}",
            is_active=True,
            updated_by=current_user.email,
        )
        db.add(cfg)
    else:
        cfg.thresholds_json = json.dumps(new_thresholds)
        cfg.updated_by = current_user.email
        cfg.updated_at = utc_now_iso()

    db.commit()
    return {
        "saved": True,
        "thresholds": new_thresholds,
        "updated_by": current_user.email,
    }
