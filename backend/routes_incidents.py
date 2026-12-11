import json
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
import ipaddress

from auth import CurrentUser, get_current_user, require_roles
from correlation import build_incident_brief, refresh_incident_summary
from database import AnalystFeedback, Asset, Incident, NetworkEvent, ResponseRecord, get_db, utc_now_iso
from event_pipeline import VALID_STREAM_MODES, serialize_asset, serialize_event, serialize_incident

router = APIRouter(prefix="/api", tags=["incidents", "assets"])

VALID_CRITICALITIES = {"low", "medium", "high", "critical"}
VALID_INCIDENT_STATUSES = {"Open", "Investigating", "Resolved", "Dismissed"}


class AssetCreate(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=120)
    ip_address: str
    owner: str = Field(..., min_length=1, max_length=120)
    location: str = Field(..., min_length=1, max_length=120)
    criticality: str = Field(default="medium")
    os_info: Optional[str] = None
    notes: Optional[str] = None

    @field_validator("ip_address")
    @classmethod
    def check_ip(cls, v: str) -> str:
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError as exc:
            raise ValueError("ip_address must be a valid IP") from exc

    @field_validator("criticality")
    @classmethod
    def check_crit(cls, v: str) -> str:
        c = v.strip().lower()
        if c not in VALID_CRITICALITIES:
            raise ValueError(f"criticality must be one of {sorted(VALID_CRITICALITIES)}")
        return c


class AssetUpdate(BaseModel):
    hostname: Optional[str] = None
    owner: Optional[str] = None
    location: Optional[str] = None
    criticality: Optional[str] = None
    os_info: Optional[str] = None
    notes: Optional[str] = None


class IncidentWorkflowUpdate(BaseModel):
    status: Optional[str] = None
    owner: Optional[str] = None
    reason: Optional[str] = None
    resolution_notes: Optional[str] = None


@router.get("/assets")
def list_assets(
    criticality: Optional[str] = None,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Asset)
    if criticality:
        q = q.filter(Asset.criticality == criticality.lower())
    assets = q.order_by(Asset.hostname.asc()).all()

    results = []
    for a in assets:
        open_count = (
            db.query(Incident)
            .filter(Incident.asset_id == a.id, Incident.status.in_(["Open", "Investigating"]))
            .count()
        )
        item = serialize_asset(a)
        item["open_incident_count"] = open_count
        results.append(item)
    return {"assets": results, "count": len(results)}


@router.post("/assets", status_code=201)
def create_asset(
    req: AssetCreate,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    existing = db.query(Asset).filter(Asset.ip_address == req.ip_address).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"Asset with IP {req.ip_address} already exists")

    asset = Asset(
        hostname=req.hostname.strip(),
        ip_address=req.ip_address,
        owner=req.owner.strip(),
        location=req.location.strip(),
        criticality=req.criticality,
        os_info=req.os_info,
        notes=req.notes,
        is_demo=False,
    )
    db.add(asset)
    db.flush()

    # Link existing unlinked events/incidents matching this IP and recompute priorities
    matching_events = (
        db.query(NetworkEvent)
        .filter((NetworkEvent.src_ip == asset.ip_address) | (NetworkEvent.dst_ip == asset.ip_address))
        .all()
    )
    affected_inc_ids = set()
    for ev in matching_events:
        if ev.asset_id is None:
            ev.asset_id = asset.id
        if ev.incident_id is not None:
            affected_inc_ids.add(ev.incident_id)

    matching_incidents = db.query(Incident).filter(Incident.primary_ip == asset.ip_address).all()
    for inc in matching_incidents:
        if inc.asset_id is None:
            inc.asset_id = asset.id
        affected_inc_ids.add(inc.id)

    for inc_id in affected_inc_ids:
        inc = db.query(Incident).filter(Incident.id == inc_id).first()
        if inc:
            refresh_incident_summary(db, inc)

    db.commit()
    db.refresh(asset)
    return serialize_asset(asset)


@router.patch("/assets/{asset_id}")
def update_asset(
    asset_id: int,
    req: AssetUpdate,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    if req.hostname is not None:
        asset.hostname = req.hostname.strip()
    if req.owner is not None:
        asset.owner = req.owner.strip()
    if req.location is not None:
        asset.location = req.location.strip()
    if req.criticality is not None:
        crit = req.criticality.strip().lower()
        if crit not in VALID_CRITICALITIES:
            raise HTTPException(status_code=400, detail="Invalid criticality")
        asset.criticality = crit
    if req.os_info is not None:
        asset.os_info = req.os_info
    if req.notes is not None:
        asset.notes = req.notes
    asset.updated_at = utc_now_iso()

    db.flush()
    for inc in db.query(Incident).filter(Incident.asset_id == asset.id).all():
        refresh_incident_summary(db, inc)
    db.commit()
    return serialize_asset(asset)


@router.get("/incidents")
def list_incidents(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    asset: Optional[str] = None,
    detector_source: Optional[str] = None,
    stream_mode: str = Query(default="all"),
    scenario_id: Optional[str] = None,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Incident)
    if stream_mode != "all":
        if stream_mode not in VALID_STREAM_MODES:
            raise HTTPException(status_code=400, detail="Invalid stream_mode")
        q = q.filter(Incident.stream_mode == stream_mode)
    if scenario_id:
        q = q.filter(Incident.scenario_id == scenario_id)
    if severity:
        q = q.filter(Incident.severity == severity.upper())
    if status:
        q = q.filter(Incident.status == status)

    incidents = q.order_by(Incident.priority_score.desc(), Incident.last_seen.desc()).all()
    filtered = []
    for inc in incidents:
        inc_asset = inc.asset
        if asset:
            needle = asset.strip().lower()
            haystack = " ".join([
                inc.primary_ip or "",
                inc_asset.hostname if inc_asset else "",
                inc_asset.ip_address if inc_asset else "",
            ]).lower()
            if needle not in haystack:
                continue
        if detector_source:
            sources = json.loads(inc.detector_sources_json or "[]")
            if detector_source not in sources and not any(detector_source.lower() in s.lower() for s in sources):
                continue
        filtered.append(serialize_incident(inc, inc_asset))

    return {"incidents": filtered, "count": len(filtered)}


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: int,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.incident_id == inc.id)
        .order_by(NetworkEvent.timestamp.asc(), NetworkEvent.id.asc())
        .all()
    )
    feedback_rows = (
        db.query(AnalystFeedback)
        .filter(AnalystFeedback.incident_id == inc.id)
        .order_by(AnalystFeedback.created_at.desc())
        .all()
    )
    response_rows = (
        db.query(ResponseRecord)
        .filter(ResponseRecord.incident_id == inc.id)
        .order_by(ResponseRecord.created_at.desc())
        .all()
    )

    feedback_by_event: Dict[int, List[Dict[str, Any]]] = {}
    for fb in feedback_rows:
        feedback_by_event.setdefault(fb.event_id, []).append({
            "id": fb.id,
            "event_id": fb.event_id,
            "analyst_email": fb.analyst_email,
            "verdict": fb.verdict,
            "note": fb.note,
            "created_at": fb.created_at,
        })

    rule_evidence = []
    model_evidence = []
    context_evidence = []
    timeline = []

    for ev in events:
        ev_dict = serialize_event(ev, inc.asset)
        ev_dict["raw_payload"] = json.loads(ev.raw_payload_json or "{}")
        ev_dict["feedback"] = feedback_by_event.get(ev.id, [])
        timeline.append(ev_dict)

        expl = ev_dict.get("explanation") or {}
        if not ev.is_attack:
            context_evidence.append({
                "event_id": ev.id,
                "timestamp": ev.timestamp,
                "source": ev.source,
                "evidence_ref": ev.evidence_ref,
                "summary": expl.get("summary") or [ev.raw_label],
                "missing_fields": ev_dict["missing_fields"],
            })
        elif ev.source in {"suricata_eve", "dpi_rule"} or ev.rule_id or ev.rule_signature:
            rule_evidence.append({
                "event_id": ev.id,
                "timestamp": ev.timestamp,
                "detector": ev.detector_name or ev.source,
                "rule_id": ev.rule_id,
                "rule_signature": ev.rule_signature or ev.raw_label,
                "severity": ev.severity,
                "evidence_ref": ev.evidence_ref,
                "details": expl.get("summary") or expl.get("explanation") or [],
                "missing_fields": ev_dict["missing_fields"],
            })
        else:
            model_evidence.append({
                "event_id": ev.id,
                "timestamp": ev.timestamp,
                "detector": ev.detector_name or "rf_baseline",
                "detector_version": ev.detector_version,
                "predicted_label": ev.normalized_label,
                "confidence": ev.confidence,
                "incident_severity": inc.severity,
                "evidence_ref": ev.evidence_ref,
                "attribution_method": expl.get("attribution_method", "none"),
                "feature_attribution": expl.get("feature_attribution", []),
                "heuristic_checks": expl.get("heuristic_checks", []),
                "heuristic_label": expl.get("heuristic_label"),
                "missing_fields": ev_dict["missing_fields"],
            })

    brief = json.loads(inc.ai_brief_json) if inc.ai_brief_json else build_incident_brief(db, inc)
    db.commit()

    return {
        "incident": serialize_incident(inc, inc.asset),
        "timeline": timeline,
        "rule_evidence": rule_evidence,
        "model_evidence": model_evidence,
        "context_evidence": context_evidence,
        "responses": [
            {
                "id": r.id,
                "incident_id": r.incident_id,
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
            for r in response_rows
        ],
        "feedback": [
            {
                "id": fb.id,
                "event_id": fb.event_id,
                "analyst_email": fb.analyst_email,
                "verdict": fb.verdict,
                "note": fb.note,
                "created_at": fb.created_at,
            }
            for fb in feedback_rows
        ],
        "ai_brief": brief,
    }


@router.post("/incidents/{incident_id}/brief")
def regenerate_incident_brief(
    incident_id: int,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    brief = build_incident_brief(db, inc)
    db.commit()
    return {"incident_id": inc.id, "ai_brief": brief}


@router.patch("/incidents/{incident_id}/workflow")
def update_incident_workflow(
    incident_id: int,
    req: IncidentWorkflowUpdate,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    if req.status is not None:
        if req.status not in VALID_INCIDENT_STATUSES:
            raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_INCIDENT_STATUSES)}")
        if req.status == "Dismissed" and (not req.reason or not req.reason.strip()):
            raise HTTPException(status_code=400, detail="A dismissal reason is required when dismissing an incident")
        inc.status = req.status
        if req.status == "Dismissed":
            inc.dismiss_reason = req.reason.strip()
        if req.status == "Resolved" and req.resolution_notes:
            inc.resolution_notes = req.resolution_notes.strip()

    if req.owner is not None:
        inc.owner = req.owner.strip() or None
    elif req.status == "Investigating" and not inc.owner:
        inc.owner = current_user.email

    if req.resolution_notes is not None and req.status != "Resolved":
        inc.resolution_notes = req.resolution_notes.strip()

    inc.updated_at = utc_now_iso()
    db.commit()
    db.refresh(inc)
    return {"incident": serialize_incident(inc, inc.asset)}
