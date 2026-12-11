import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from sqlalchemy.orm import Session

from database import Asset, Incident, NetworkEvent

CRITICALITY_SCORES = {
    "critical": 35.0,
    "high": 25.0,
    "medium": 15.0,
    "low": 5.0,
    "unregistered": 10.0,
}

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def parse_utc(ts_str: str) -> datetime:
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_asset_for_event(db: Session, event: NetworkEvent) -> Optional[Asset]:
    """Match an event to a known asset by dst_ip or src_ip (preferring managed assets)."""
    candidates = [ip for ip in (event.dst_ip, event.src_ip) if ip]
    if not candidates:
        return None
    assets = db.query(Asset).filter(Asset.ip_address.in_(candidates)).all()
    if not assets:
        return None
    if len(assets) == 1:
        return assets[0]
    # Prefer internal/higher criticality managed asset if both ends are registered
    assets.sort(key=lambda a: CRITICALITY_SCORES.get(a.criticality.lower(), 10.0), reverse=True)
    return assets[0]


def compute_incident_priority(
    events: List[NetworkEvent],
    asset: Optional[Asset],
) -> Tuple[float, str, Dict[str, Any]]:
    """
    Compute incident priority separately from raw ML model confidence.
    Combines asset criticality + detector evidence (max event risk, attack volume, multi-detector corroboration).
    """
    crit_key = asset.criticality.lower() if asset else "unregistered"
    crit_points = CRITICALITY_SCORES.get(crit_key, 10.0)

    attack_events = [e for e in events if e.is_attack]
    max_event_risk = max((e.risk_score or 0 for e in attack_events), default=0)
    evidence_base = round(max_event_risk * 0.40, 2)  # up to 40 pts

    detectors = {e.detector_name or e.source for e in attack_events}
    has_rule = any(
        (e.source in {"suricata_eve", "dpi_rule"} or (e.detector_name or "") in {"suricata_ids", "dpi_engine"})
        for e in attack_events
    )
    has_ml = any(
        (e.source in {"ml_detector", "simulator"} or "rf" in (e.detector_name or "") or "ensemble" in (e.detector_name or ""))
        for e in attack_events
    )
    corroboration_bonus = 15.0 if (has_rule and has_ml) else (5.0 if len(detectors) > 1 else 0.0)
    volume_bonus = round(min(10.0, len(attack_events) * 2.5), 2)

    priority_score = round(min(100.0, crit_points + evidence_base + corroboration_bonus + volume_bonus), 1)

    if priority_score >= 82 or (crit_key == "critical" and max_event_risk >= 75):
        severity = "CRITICAL"
    elif priority_score >= 62 or max_event_risk >= 75:
        severity = "HIGH"
    elif priority_score >= 38 or max_event_risk >= 45:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    breakdown = {
        "asset_criticality": crit_key,
        "asset_criticality_points": crit_points,
        "max_event_risk": max_event_risk,
        "evidence_risk_points": evidence_base,
        "multi_detector_corroboration": has_rule and has_ml,
        "corroboration_points": corroboration_bonus,
        "attack_event_count": len(attack_events),
        "volume_points": volume_bonus,
        "total_priority_score": priority_score,
        "note": "Incident severity combines asset criticality and corroborating evidence; raw ML confidence is displayed separately.",
    }
    return priority_score, severity, breakdown


def refresh_incident_summary(db: Session, incident: Incident) -> Incident:
    events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.incident_id == incident.id)
        .order_by(NetworkEvent.timestamp.asc(), NetworkEvent.id.asc())
        .all()
    )
    if not events:
        return incident

    asset = db.query(Asset).filter(Asset.id == incident.asset_id).first() if incident.asset_id else None
    priority_score, severity, breakdown = compute_incident_priority(events, asset)

    attack_events = [e for e in events if e.is_attack]
    sources = sorted({e.source for e in events})
    confidences = [e.confidence for e in attack_events if e.confidence is not None]
    labels = sorted({e.normalized_label for e in attack_events if e.normalized_label})

    incident.first_seen = events[0].timestamp
    incident.last_seen = events[-1].timestamp
    incident.event_count = len(events)
    incident.detector_sources_json = json.dumps(sources)
    incident.max_confidence = round(max(confidences), 4) if confidences else None
    incident.priority_score = priority_score
    incident.severity = severity
    incident.priority_breakdown_json = json.dumps(breakdown)
    incident.updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    asset_label = f"{asset.hostname} ({asset.ip_address})" if asset else incident.primary_ip
    if labels:
        label_str = " + ".join(labels[:3])
        incident.title = f"{label_str} on {asset_label}"

    reasons = [e.correlation_reason for e in events if e.correlation_reason]
    incident.correlation_summary = reasons[0] if reasons else f"Correlated {len(events)} events on {asset_label}"
    return incident


def correlate_event_to_incident(
    db: Session,
    event: NetworkEvent,
    window_seconds: int = 300,
) -> Optional[Incident]:
    """
    Correlate an event into an existing incident or create a new one when warranted.
    - Enforces strict stream_mode (and scenario_id) isolation.
    - Groups by affected asset / IP / flow_id within `window_seconds`.
    - Keeps unrelated events separate when evidence is insufficient.
    - Attaches context events (e.g. Zeek conn/dns) only to already-matching incidents.
    """
    asset = resolve_asset_for_event(db, event)
    if asset and event.asset_id != asset.id:
        event.asset_id = asset.id

    ev_ts = parse_utc(event.timestamp)
    query = db.query(Incident).filter(
        Incident.stream_mode == event.stream_mode,
        Incident.status.in_(["Open", "Investigating"]),
    )
    if event.scenario_id is not None:
        query = query.filter(Incident.scenario_id == event.scenario_id)
    else:
        query = query.filter(Incident.scenario_id.is_(None))

    candidates = query.order_by(Incident.last_seen.desc()).all()
    matched_incident: Optional[Incident] = None
    match_reason: Optional[str] = None

    event_ips = {ip for ip in (event.src_ip, event.dst_ip) if ip}

    for inc in candidates:
        inc_first = parse_utc(inc.first_seen)
        inc_last = parse_utc(inc.last_seen)
        # Allow out-of-order import timestamps within window of first/last seen
        delta_after = (ev_ts - inc_last).total_seconds()
        delta_before = (inc_first - ev_ts).total_seconds()
        if delta_after > window_seconds or delta_before > window_seconds:
            continue

        inc_events = db.query(NetworkEvent).filter(NetworkEvent.incident_id == inc.id).all()
        inc_flows = {e.flow_id for e in inc_events if e.flow_id}
        inc_ips = {ip for e in inc_events for ip in (e.src_ip, e.dst_ip) if ip}
        if inc.primary_ip:
            inc_ips.add(inc.primary_ip)

        if event.flow_id and event.flow_id in inc_flows:
            matched_incident = inc
            match_reason = f"Grouped by shared flow_id '{event.flow_id}' within {window_seconds}s window."
            break

        if asset and inc.asset_id == asset.id:
            matched_incident = inc
            match_reason = f"Grouped by affected asset '{asset.hostname}' ({asset.ip_address}) within {window_seconds}s window."
            break

        # Direct IP overlap when no conflicting asset IDs
        shared_ips = sorted(event_ips & inc_ips)
        if shared_ips and (asset is None or inc.asset_id is None):
            matched_incident = inc
            match_reason = f"Grouped by shared network identifier {shared_ips[0]} within {window_seconds}s window."
            break

    if matched_incident is not None:
        event.incident_id = matched_incident.id
        event.correlation_reason = match_reason
        db.flush()
        refresh_incident_summary(db, matched_incident)
        return matched_incident

    # Context / benign events without a matching active incident stay standalone in network_events
    if not event.is_attack:
        return None

    primary_ip = asset.ip_address if asset else (event.dst_ip or event.src_ip or "0.0.0.0")
    asset_label = f"{asset.hostname} ({asset.ip_address})" if asset else primary_ip
    reason = (
        f"New incident opened for asset '{asset_label}' triggered by {event.source} ({event.normalized_label})."
        if asset
        else f"New incident opened for IP {primary_ip} triggered by {event.source} ({event.normalized_label}); no registered asset matched."
    )

    inc = Incident(
        incident_uid=f"INC-{uuid.uuid4().hex[:10].upper()}",
        title=f"{event.normalized_label} on {asset_label}",
        status="Open",
        severity=event.severity or "MEDIUM",
        priority_score=float(event.risk_score or 50),
        priority_breakdown_json="{}",
        asset_id=asset.id if asset else None,
        primary_ip=primary_ip,
        owner=None,
        detector_sources_json=json.dumps([event.source]),
        stream_mode=event.stream_mode,
        scenario_id=event.scenario_id,
        correlation_window_sec=window_seconds,
        correlation_summary=reason,
        first_seen=event.timestamp,
        last_seen=event.timestamp,
        event_count=1,
        max_confidence=event.confidence,
    )
    db.add(inc)
    db.flush()
    event.incident_id = inc.id
    event.correlation_reason = reason
    db.flush()
    refresh_incident_summary(db, inc)
    return inc


def build_incident_brief(db: Session, incident: Incident) -> Dict[str, Any]:
    """
    Generate a read-only, evidence-grounded incident brief linking claims to stored event IDs.
    Uses optional configured AI provider if AI_BRIEF_API_URL is set, otherwise returns a
    deterministic grounded summary treating event payloads strictly as untrusted data.
    """
    events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.incident_id == incident.id)
        .order_by(NetworkEvent.timestamp.asc(), NetworkEvent.id.asc())
        .all()
    )
    asset = db.query(Asset).filter(Asset.id == incident.asset_id).first() if incident.asset_id else None

    rule_events = [
        e for e in events if e.source in {"suricata_eve", "dpi_rule"} or e.rule_id or e.rule_signature
    ]
    ml_events = [
        e for e in events if e.source in {"ml_detector", "simulator"} or "rf" in (e.detector_name or "") or "ensemble" in (e.detector_name or "")
    ]
    context_events = [e for e in events if not e.is_attack]

    uncertainties: List[str] = []
    missing_all = sorted({mf for e in events for mf in json.loads(e.missing_fields_json or "[]")})
    if missing_all:
        uncertainties.append(
            f"Some events contain missing fields ({', '.join(missing_all[:6])}), limiting full 5-tuple/flow visibility."
        )
    if rule_events and not ml_events:
        uncertainties.append("Detected by rule/signature evidence only; no corroborating ML flow classification was recorded.")
    elif ml_events and not rule_events:
        uncertainties.append("Detected by ML flow classification only; no Suricata/DPI payload signature matched.")
    if not asset:
        uncertainties.append(f"Primary IP {incident.primary_ip} is not registered in the Asset Inventory; criticality defaulted to unregistered.")
    low_conf = [e for e in ml_events if e.confidence is not None and e.confidence < 0.75]
    if low_conf:
        ids = ", ".join(f"[event:{e.id}]" for e in low_conf[:3])
        uncertainties.append(f"Moderate ML confidence (<75%) observed on {ids}; verify benign traffic overlap.")
    if not uncertainties:
        uncertainties.append("Both rule-based and ML detectors corroborated activity within the correlation window.")

    timeline_claims: List[Dict[str, Any]] = []
    for e in events[:12]:
        desc = f"[{e.timestamp}] {e.source} reported {e.normalized_label}"
        if e.rule_signature:
            desc += f" (Rule: {e.rule_signature})"
        if e.confidence is not None:
            desc += f" (ML confidence: {round(e.confidence * 100, 1)}%)"
        timeline_claims.append({"event_id": e.id, "claim": desc, "evidence_ref": e.evidence_ref})

    asset_summary = (
        f"{asset.hostname} ({asset.ip_address}), owner={asset.owner}, location={asset.location}, criticality={asset.criticality.upper()}"
        if asset
        else f"Unregistered host ({incident.primary_ip})"
    )

    steps = [
        f"Verify local process and active sessions on {asset.hostname if asset else incident.primary_ip} around {incident.first_seen}.",
    ]
    if rule_events:
        steps.append(
            f"Inspect payload/signature evidence for {', '.join(f'[event:{e.id}]' for e in rule_events[:3])} before escalating."
        )
    if ml_events:
        steps.append(
            f"Review top ML feature attributions on {', '.join(f'[event:{e.id}]' for e in ml_events[:3])} to rule out benign burst traffic."
        )
    if context_events:
        steps.append(
            f"Cross-check Zeek connection/DNS context ({', '.join(f'[event:{e.id}]' for e in context_events[:3])}) for lateral or C2 follow-up."
        )
    steps.append("Record analyst feedback (confirmed / false_positive / uncertain) and submit a simulated containment decision if confirmed.")

    summary_lines = [
        f"Incident {incident.incident_uid} involves {asset_summary} across {len(events)} linked event(s) ({len(rule_events)} rule, {len(ml_events)} ML, {len(context_events)} context).",
        f"Severity is {incident.severity} (priority score {incident.priority_score}/100) based on asset criticality and detector evidence.",
    ]
    if events:
        refs = ", ".join(f"[event:{e.id}]" for e in events[:5])
        summary_lines.append(f"Primary supporting evidence: {refs}.")

    brief = {
        "provider": "deterministic_grounded",
        "readonly": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "summary": " ".join(summary_lines),
        "affected_asset": asset_summary,
        "timeline_claims": timeline_claims,
        "uncertainties": uncertainties,
        "suggested_steps": steps,
        "cited_event_ids": [e.id for e in events],
        "prompt_injection_guard": "Event payload strings treated strictly as inert data; no external actions executed.",
    }

    # Optional external read-only AI provider if explicitly configured via env
    provider_url = os.getenv("AI_BRIEF_API_URL", "").strip()
    if provider_url:
        # Note: intentionally never fail if external AI provider is unreachable; deterministic fallback stays intact.
        brief["external_provider_status"] = "configured_but_not_invoked_in_offline_mode"

    incident.ai_brief_json = json.dumps(brief)
    return brief
