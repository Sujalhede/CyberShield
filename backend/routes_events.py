import json
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import CurrentUser, get_current_user, require_roles
from database import NetworkEvent, get_db
from event_pipeline import VALID_STREAM_MODES, persist_canonical_event, serialize_event
from importers import parse_suricata_eve, parse_zeek_logs

router = APIRouter(prefix="/api", tags=["events"])


class SuricataImportRequest(BaseModel):
    content: str = Field(..., min_length=1)
    stream_mode: str = Field(default="live")
    scenario_id: Optional[str] = None
    capture_id: Optional[str] = None
    correlation_window_sec: int = Field(default=300, ge=10, le=86400)


class ZeekImportRequest(BaseModel):
    content: str = Field(..., min_length=1)
    log_kind: str = Field(default="auto")
    stream_mode: str = Field(default="live")
    scenario_id: Optional[str] = None
    capture_id: Optional[str] = None
    correlation_window_sec: int = Field(default=300, ge=10, le=86400)


@router.post("/import/suricata")
def import_suricata_alerts(
    req: SuricataImportRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    mode = req.stream_mode.strip().lower()
    if mode not in VALID_STREAM_MODES:
        raise HTTPException(status_code=400, detail=f"Invalid stream_mode '{req.stream_mode}'")

    parsed = parse_suricata_eve(
        req.content,
        stream_mode=mode,
        scenario_id=req.scenario_id,
        capture_id=req.capture_id,
    )

    imported_events = []
    dedup_count = 0
    incident_ids = set()

    for ev_data in parsed["events"]:
        ev, created, inc = persist_canonical_event(
            db,
            ev_data,
            auto_correlate=True,
            correlation_window_sec=req.correlation_window_sec,
        )
        if created:
            imported_events.append(serialize_event(ev))
        else:
            dedup_count += 1
        if inc is not None:
            incident_ids.add(inc.id)

    db.commit()

    return {
        "status": "partial_errors" if parsed["errors"] and imported_events else ("failed" if parsed["errors"] and not imported_events and dedup_count == 0 else "ok"),
        "stream_mode": mode,
        "imported_count": len(imported_events),
        "deduplicated_count": dedup_count,
        "skipped_non_alerts": parsed["skipped_non_alerts"],
        "errors": parsed["errors"],
        "incident_ids": sorted(incident_ids),
        "events": imported_events[:50],
        "imported_by": current_user.email,
    }


@router.post("/import/zeek")
def import_zeek_context(
    req: ZeekImportRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    mode = req.stream_mode.strip().lower()
    if mode not in VALID_STREAM_MODES:
        raise HTTPException(status_code=400, detail=f"Invalid stream_mode '{req.stream_mode}'")
    if req.log_kind.lower() not in {"auto", "conn", "dns"}:
        raise HTTPException(status_code=400, detail="log_kind must be auto, conn, or dns")

    parsed = parse_zeek_logs(
        req.content,
        log_kind=req.log_kind,
        stream_mode=mode,
        scenario_id=req.scenario_id,
        capture_id=req.capture_id,
    )

    imported_events = []
    dedup_count = 0
    linked_incidents = set()

    for ev_data in parsed["events"]:
        ev, created, inc = persist_canonical_event(
            db,
            ev_data,
            auto_correlate=True,
            correlation_window_sec=req.correlation_window_sec,
        )
        if created:
            imported_events.append(serialize_event(ev))
        else:
            dedup_count += 1
        if inc is not None:
            linked_incidents.add(inc.id)

    db.commit()

    return {
        "status": "partial_errors" if parsed["errors"] and imported_events else ("failed" if parsed["errors"] and not imported_events and dedup_count == 0 else "ok"),
        "readonly": True,
        "log_kind": parsed["log_kind"],
        "stream_mode": mode,
        "imported_count": len(imported_events),
        "deduplicated_count": dedup_count,
        "errors": parsed["errors"],
        "linked_incident_ids": sorted(linked_incidents),
        "events": imported_events[:50],
        "imported_by": current_user.email,
    }


@router.get("/events")
def list_events(
    stream_mode: str = Query(default="live"),
    scenario_id: Optional[str] = None,
    source: Optional[str] = None,
    incident_id: Optional[int] = None,
    ip: Optional[str] = None,
    attack_only: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(NetworkEvent)
    if stream_mode != "all":
        if stream_mode not in VALID_STREAM_MODES:
            raise HTTPException(status_code=400, detail="Invalid stream_mode")
        q = q.filter(NetworkEvent.stream_mode == stream_mode)
    if scenario_id:
        q = q.filter(NetworkEvent.scenario_id == scenario_id)
    if source:
        q = q.filter(NetworkEvent.source == source)
    if incident_id is not None:
        q = q.filter(NetworkEvent.incident_id == incident_id)
    if ip:
        q = q.filter((NetworkEvent.src_ip == ip) | (NetworkEvent.dst_ip == ip))
    if attack_only:
        q = q.filter(NetworkEvent.is_attack.is_(True))

    total = q.count()
    rows = (
        q.order_by(NetworkEvent.timestamp.desc(), NetworkEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "stream_mode": stream_mode,
        "events": [serialize_event(ev) for ev in rows],
    }


@router.get("/events/{event_id}")
def get_event_detail(
    event_id: int,
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ev = db.query(NetworkEvent).filter(NetworkEvent.id == event_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Event not found")
    data = serialize_event(ev)
    data["raw_payload"] = json.loads(ev.raw_payload_json or "{}")
    return data
