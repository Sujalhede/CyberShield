import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from auth import CurrentUser, get_current_user, require_roles
from database import DetectorHealthRecord, NetworkEvent, get_db
from demo_seed import seed_college_lab_demo
from ml_detector import ml_detector
from sniffer_engine import SCAPY_AVAILABLE

router = APIRouter(prefix="/api", tags=["health", "demo"])


class SwitchDetectorRequest(BaseModel):
    detector_name: str  # rf_baseline | stacked_ensemble


@router.get("/detector-health")
def get_detector_health(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    summary = ml_detector.get_health_summary()
    db_records = db.query(DetectorHealthRecord).all()

    recent_errors = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.event_type == "error")
        .order_by(NetworkEvent.id.desc())
        .limit(10)
        .all()
    )

    warnings = []
    if summary["status"] == "unavailable":
        warnings.append("No ML detector is currently loaded; predictions will fail closed (503) rather than return benign.")
    elif summary["status"] == "degraded":
        warnings.append("Running on Random Forest baseline; stacked ensemble is unavailable or not loaded.")
    if summary["missing_feature_rate"] > 0:
        warnings.append(f"Observed missing-feature requests ({summary['missing_feature_rate']*100:.1f}% of predictions).")
    if summary["failed_predictions"] > 0:
        warnings.append(f"{summary['failed_predictions']} prediction(s) failed validation or model inference.")
    if not SCAPY_AVAILABLE:
        warnings.append("Scapy/libpcap packet capture driver is unavailable on host; live raw sniffing falls back to simulation/imports.")

    # Check if libpcap is missing on Windows even when scapy is installed
    pcap_warning = None
    try:
        from scapy.all import conf
        if not getattr(conf, "use_pcap", True):
            pcap_warning = "libpcap/Npcap driver is not active on this host; use Suricata/Zeek imports or replay."
    except Exception:
        pcap_warning = "Live packet capture driver check failed; use recorded imports or replay."
    if pcap_warning and pcap_warning not in warnings:
        warnings.append(pcap_warning)

    return {
        **summary,
        "incomplete_evidence": len(warnings) > 0,
        "warnings": warnings,
        "persisted_snapshots": [
            {
                "detector_name": r.detector_name,
                "model_version": r.model_version,
                "status": r.status,
                "last_event_time": r.last_event_time,
                "inference_latency_ms": r.inference_latency_ms,
                "missing_feature_rate": r.missing_feature_rate,
                "failed_predictions": r.failed_predictions,
                "total_predictions": r.total_predictions,
                "error_message": r.error_message,
                "updated_at": r.updated_at,
            }
            for r in db_records
        ],
        "recent_inference_errors": [
            {
                "id": ev.id,
                "timestamp": ev.timestamp,
                "detector_name": ev.detector_name,
                "label": ev.normalized_label,
                "missing_fields": json.loads(ev.missing_fields_json or "[]"),
                "explanation": json.loads(ev.explanation_json or "{}"),
            }
            for ev in recent_errors
        ],
    }


@router.post("/detector-health/active")
def switch_active_detector(
    req: SwitchDetectorRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
):
    name = req.detector_name.strip()
    if name == "stacked_ensemble":
        if ml_detector.ensemble_models is None:
            raise HTTPException(status_code=503, detail=ml_detector.ensemble_error or "Stacked ensemble unavailable")
        ml_detector.active_detector = "stacked_ensemble"
    elif name == "rf_baseline":
        if ml_detector.rf_model is None:
            raise HTTPException(status_code=503, detail=ml_detector.rf_error or "RF baseline unavailable")
        ml_detector.active_detector = "rf_baseline"
    else:
        raise HTTPException(status_code=400, detail="detector_name must be 'rf_baseline' or 'stacked_ensemble'")
    return {"active_detector": ml_detector.active_detector, "health": ml_detector.get_health_summary()}


@router.post("/demo/college-lab")
def trigger_college_lab_seed(
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return seed_college_lab_demo(db, actor_email=current_user.email)
