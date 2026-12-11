import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from database import Asset, Incident, NetworkEvent, utc_now_iso
from importers import normalize_timestamp
from correlation import correlate_event_to_incident, resolve_asset_for_event

VALID_STREAM_MODES = {"live", "replay", "demo"}


def normalize_attack_label(raw_label: Optional[str], category: Optional[str] = None) -> str:
    if not raw_label and not category:
        return "UNKNOWN"
    text = f"{raw_label or ''} {category or ''}".upper()
    if "BENIGN" in text or "NORMAL" in text:
        return "BENIGN"
    if "SQL" in text:
        return "SQLi"
    if "XSS" in text or "CROSS-SITE SCRIPT" in text:
        return "XSS"
    if "TRAVERSAL" in text or "LFI" in text or "/ETC/PASSWD" in text:
        return "PathTraversal"
    if "CMDI" in text or "COMMAND INJECTION" in text:
        return "CMDi"
    if "WEB" in text or "HTTP_FLOOD" in text:
        return "WebAttack"
    if "DDOS" in text or "DOS" in text or "SYN FLOOD" in text:
        return "DDoS"
    if "PORTSCAN" in text or "PORT SCAN" in text or "NMAP" in text or "SCAN" in text:
        return "PortScan"
    if "BRUTE" in text or "SSH" in text or "FTP" in text or "CREDENTIAL" in text:
        return "BruteForce"
    if "BOT" in text or "C2" in text or "BEACON" in text or "DNS_MALICIOUS" in text or "DGA" in text:
        return "Bot"
    if "INFILT" in text:
        return "Infiltration"
    if "DNS_TUNNEL" in text:
        return "DNSTunneling"
    if "ZERO-DAY" in text:
        return "ZERO-DAY"
    if "ZEEK" in text or "CONTEXT" in text:
        return "CONTEXT"
    return str(raw_label or category or "UNKNOWN")


def compute_event_uid(payload: Dict[str, Any]) -> str:
    """Deterministic SHA-256 fingerprint for deduplicating repeated imports and replay records."""
    parts = [
        str(payload.get("stream_mode") or "live"),
        str(payload.get("scenario_id") or ""),
        str(payload.get("capture_id") or ""),
        str(payload.get("source") or ""),
        str(payload.get("timestamp") or ""),
        str(payload.get("src_ip") or ""),
        str(payload.get("dst_ip") or ""),
        str(payload.get("src_port") if payload.get("src_port") is not None else ""),
        str(payload.get("dst_port") if payload.get("dst_port") is not None else ""),
        str(payload.get("protocol") or ""),
        str(payload.get("flow_id") or ""),
        str(payload.get("event_type") or ""),
        str(payload.get("rule_id") or ""),
        str(payload.get("raw_label") or ""),
        str(payload.get("evidence_ref") or ""),
    ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:32]


def persist_canonical_event(
    db: Session,
    event_data: Dict[str, Any],
    *,
    auto_correlate: bool = True,
    correlation_window_sec: int = 300,
) -> Tuple[NetworkEvent, bool, Optional[Incident]]:
    """
    Validate, normalize, deduplicate, and persist a canonical NetworkEvent.
    Returns (NetworkEvent, created_flag, correlated_Incident_or_None).
    """
    stream_mode = str(event_data.get("stream_mode") or "live").lower()
    if stream_mode not in VALID_STREAM_MODES:
        raise ValueError(f"Unsupported stream_mode '{stream_mode}'. Expected one of {sorted(VALID_STREAM_MODES)}.")

    ts_raw = event_data.get("timestamp")
    missing_fields: List[str] = list(event_data.get("missing_fields") or [])
    if ts_raw:
        ts_iso = normalize_timestamp(ts_raw)
    else:
        ts_iso = utc_now_iso()
        if "timestamp" not in missing_fields:
            missing_fields.append("timestamp")

    src_ip = event_data.get("src_ip")
    dst_ip = event_data.get("dst_ip")
    for field_key, val in [
        ("src_ip", src_ip),
        ("dst_ip", dst_ip),
        ("src_port", event_data.get("src_port")),
        ("dst_port", event_data.get("dst_port")),
        ("protocol", event_data.get("protocol")),
        ("flow_id", event_data.get("flow_id")),
    ]:
        if (val is None or val == "") and field_key not in missing_fields:
            missing_fields.append(field_key)

    raw_label = event_data.get("raw_label") or event_data.get("label")
    normalized_label = event_data.get("normalized_label") or normalize_attack_label(
        raw_label, event_data.get("category")
    )

    canonical_for_uid = {
        **event_data,
        "stream_mode": stream_mode,
        "timestamp": ts_iso,
        "raw_label": raw_label,
    }
    event_uid = event_data.get("event_uid") or compute_event_uid(canonical_for_uid)

    existing = db.query(NetworkEvent).filter(NetworkEvent.event_uid == event_uid).first()
    if existing is not None:
        existing_inc = (
            db.query(Incident).filter(Incident.id == existing.incident_id).first()
            if existing.incident_id
            else None
        )
        return existing, False, existing_inc

    ev = NetworkEvent(
        event_uid=event_uid,
        timestamp=ts_iso,
        ingested_at=utc_now_iso(),
        source=str(event_data.get("source") or "ml_detector"),
        stream_mode=stream_mode,
        scenario_id=event_data.get("scenario_id"),
        capture_id=event_data.get("capture_id"),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=event_data.get("src_port"),
        dst_port=event_data.get("dst_port"),
        protocol=event_data.get("protocol"),
        flow_id=event_data.get("flow_id"),
        event_type=str(event_data.get("event_type") or "alert"),
        detector_name=event_data.get("detector_name"),
        detector_version=event_data.get("detector_version"),
        raw_label=raw_label,
        normalized_label=normalized_label,
        is_attack=bool(event_data.get("is_attack", False)),
        confidence=event_data.get("confidence"),
        severity=str(event_data.get("severity") or "LOW"),
        risk_score=int(event_data.get("risk_score") or 0),
        rule_id=event_data.get("rule_id"),
        rule_signature=event_data.get("rule_signature"),
        evidence_ref=event_data.get("evidence_ref"),
        features_json=json.dumps(event_data.get("features") or {}),
        missing_fields_json=json.dumps(sorted(set(missing_fields))),
        explanation_json=json.dumps(event_data.get("explanation") or {}),
        raw_payload_json=json.dumps(event_data.get("raw_payload") or {}),
        ground_truth_label=event_data.get("ground_truth_label"),
    )

    asset = resolve_asset_for_event(db, ev)
    if asset is not None:
        ev.asset_id = asset.id

    db.add(ev)
    db.flush()

    incident: Optional[Incident] = None
    if auto_correlate:
        incident = correlate_event_to_incident(db, ev, window_seconds=correlation_window_sec)

    return ev, True, incident


def serialize_asset(asset: Optional[Asset]) -> Optional[Dict[str, Any]]:
    if asset is None:
        return None
    return {
        "id": asset.id,
        "hostname": asset.hostname,
        "ip_address": asset.ip_address,
        "owner": asset.owner,
        "location": asset.location,
        "criticality": asset.criticality,
        "os_info": asset.os_info,
        "notes": asset.notes,
        "is_demo": asset.is_demo,
        "created_at": asset.created_at,
        "updated_at": asset.updated_at,
    }


def serialize_event(ev: NetworkEvent, asset: Optional[Asset] = None) -> Dict[str, Any]:
    explanation = json.loads(ev.explanation_json or "{}")
    features = json.loads(ev.features_json or "{}")
    missing_fields = json.loads(ev.missing_fields_json or "[]")
    target_asset = asset or ev.asset
    return {
        "id": ev.id,
        "event_uid": ev.event_uid,
        "timestamp": ev.timestamp,
        "ingested_at": ev.ingested_at,
        "source": ev.source,
        "stream_mode": ev.stream_mode,
        "scenario_id": ev.scenario_id,
        "capture_id": ev.capture_id,
        "asset_id": ev.asset_id,
        "asset": serialize_asset(target_asset) if target_asset else None,
        "ip": ev.src_ip or ev.dst_ip or "Unknown",
        "src_ip": ev.src_ip,
        "dst_ip": ev.dst_ip,
        "src_port": ev.src_port,
        "dst_port": ev.dst_port,
        "protocol": ev.protocol,
        "flow_id": ev.flow_id,
        "event_type": ev.event_type,
        "detector_name": ev.detector_name,
        "detector_version": ev.detector_version,
        "raw_label": ev.raw_label,
        "label": ev.normalized_label,
        "normalized_label": ev.normalized_label,
        "is_attack": ev.is_attack,
        "confidence": ev.confidence,
        "severity": ev.severity,
        "risk_score": ev.risk_score,
        "rule_id": ev.rule_id,
        "rule_signature": ev.rule_signature,
        "evidence_ref": ev.evidence_ref,
        "features": features,
        "missing_fields": missing_fields,
        "explanation": explanation,
        "incident_id": ev.incident_id,
        "correlation_reason": ev.correlation_reason,
    }


def serialize_incident(inc: Incident, asset: Optional[Asset] = None) -> Dict[str, Any]:
    target_asset = asset or inc.asset
    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "priority_score": inc.priority_score,
        "priority_breakdown": json.loads(inc.priority_breakdown_json or "{}"),
        "asset_id": inc.asset_id,
        "asset": serialize_asset(target_asset) if target_asset else None,
        "primary_ip": inc.primary_ip,
        "owner": inc.owner,
        "detector_sources": json.loads(inc.detector_sources_json or "[]"),
        "stream_mode": inc.stream_mode,
        "scenario_id": inc.scenario_id,
        "correlation_window_sec": inc.correlation_window_sec,
        "correlation_summary": inc.correlation_summary,
        "first_seen": inc.first_seen,
        "last_seen": inc.last_seen,
        "event_count": inc.event_count,
        "max_confidence": inc.max_confidence,
        "dismiss_reason": inc.dismiss_reason,
        "resolution_notes": inc.resolution_notes,
        "ai_brief": json.loads(inc.ai_brief_json) if inc.ai_brief_json else None,
        "created_at": inc.created_at,
        "updated_at": inc.updated_at,
    }
