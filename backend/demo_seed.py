from datetime import datetime, timedelta, timezone
from typing import Any, Dict
from sqlalchemy.orm import Session

from correlation import build_incident_brief
from database import Incident, NetworkEvent, ResponseRecord, utc_now_iso
from event_pipeline import persist_canonical_event
from replay_engine import ensure_scenario_assets, evaluate_recorded_event, get_scenario


def seed_college_lab_demo(db: Session, actor_email: str = "demo-seed@cybershield.local") -> Dict[str, Any]:
    """
    Idempotently seed the 'College Lab' scenario under stream_mode='demo':
    - Normal activity on Lab-PC-02 & Lab-PC-14
    - A benign false-positive alert on Lab-PC-02 an analyst can dismiss with a reason
    - A corroborated multi-event grouped incident for Lab-PC-14 with linked evidence and a simulated response
    """
    scenario = get_scenario("college_lab")
    if not scenario:
        raise ValueError("college_lab scenario fixture not found")

    ensure_scenario_assets(db, scenario)
    db.flush()

    created_events = 0
    deduplicated_events = 0
    incident_ids = set()

    for rec in scenario.get("events", []):
        ev_data = evaluate_recorded_event(
            rec,
            scenario_id="college_lab",
            stream_mode="demo",
        )
        ev, created, inc = persist_canonical_event(db, ev_data, auto_correlate=True)
        if created:
            created_events += 1
        else:
            deduplicated_events += 1
        if inc is not None:
            incident_ids.add(inc.id)

    db.flush()

    # Locate the Lab-PC-14 grouped incident and generate its deterministic AI brief + simulated response
    lab14_inc = (
        db.query(Incident)
        .filter(
            Incident.stream_mode == "demo",
            Incident.scenario_id == "college_lab",
            Incident.primary_ip == "10.20.4.14",
        )
        .first()
    )
    if lab14_inc is not None:
        build_incident_brief(db, lab14_inc)
        idem_key = f"demo-college-lab-resp-{lab14_inc.id}"
        existing_resp = db.query(ResponseRecord).filter(ResponseRecord.idempotency_key == idem_key).first()
        if not existing_resp:
            exp = (datetime.now(timezone.utc) + timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            db.add(
                ResponseRecord(
                    incident_id=lab14_inc.id,
                    idempotency_key=idem_key,
                    action_type="quarantine_ip",
                    target_ip="185.220.101.14",
                    target_hostname="Lab-PC-14",
                    status="simulated",
                    outcome_label="SIMULATED_ONLY — Seeded College Lab demo quarantine (host firewall unchanged)",
                    is_simulated=True,
                    actor=actor_email,
                    reason="Seeded demo: corroborated SSH scan + brute-force flow against Lab-PC-14",
                    duration_minutes=30,
                    expires_at=exp,
                )
            )

    # Also build brief for the benign Lab-PC-02 alert so analysts can inspect and dismiss it
    lab02_inc = (
        db.query(Incident)
        .filter(
            Incident.stream_mode == "demo",
            Incident.scenario_id == "college_lab",
            Incident.primary_ip == "10.20.4.102",
        )
        .first()
    )
    if lab02_inc is not None:
        lab02_inc.severity = "LOW"
        build_incident_brief(db, lab02_inc)

    db.commit()

    from main import agent
    agent.sync_from_db(db)

    total_demo_events = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.stream_mode == "demo", NetworkEvent.scenario_id == "college_lab")
        .count()
    )

    return {
        "status": "ok",
        "scenario_id": "college_lab",
        "is_synthetic_demo": True,
        "stream_mode": "demo",
        "created_events": created_events,
        "deduplicated_events": deduplicated_events,
        "total_demo_events": total_demo_events,
        "incident_ids": sorted(incident_ids),
        "lab_pc_14_incident_id": lab14_inc.id if lab14_inc else None,
        "dismissible_benign_incident_id": lab02_inc.id if lab02_inc else None,
        "seeded_at": utc_now_iso(),
    }
