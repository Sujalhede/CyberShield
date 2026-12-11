import asyncio
import json
import os
import uuid
from typing import Any, Callable, Dict, List, Optional
from sqlalchemy.orm import Session

from database import Asset, Incident, NetworkEvent, ResponseRecord, utc_now_iso
from event_pipeline import compute_event_uid, persist_canonical_event, serialize_event
from importers import normalize_timestamp
from ml_detector import ml_detector
from xai_engine import explain as xai_explain

SCENARIOS_PATH = os.path.join(os.path.dirname(__file__), "fixtures", "scenarios.json")


def load_scenarios() -> List[Dict[str, Any]]:
    with open(SCENARIOS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("scenarios", [])


def get_scenario(scenario_id: str) -> Optional[Dict[str, Any]]:
    for sc in load_scenarios():
        if sc["scenario_id"] == scenario_id:
            return sc
    return None


def ensure_scenario_assets(db: Session, scenario: Dict[str, Any]) -> None:
    for a in scenario.get("assets", []):
        existing = db.query(Asset).filter(Asset.ip_address == a["ip_address"]).first()
        if not existing:
            db.add(
                Asset(
                    hostname=a["hostname"],
                    ip_address=a["ip_address"],
                    owner=a.get("owner", "Lab IT"),
                    location=a.get("location", "Campus"),
                    criticality=a.get("criticality", "medium"),
                    os_info=a.get("os_info"),
                    is_demo=bool(a.get("is_demo", True)),
                )
            )
    db.flush()


def evaluate_recorded_event(
    rec: Dict[str, Any],
    *,
    scenario_id: str,
    stream_mode: str = "replay",
    detector_mode: Optional[str] = None,
    threshold_override: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Convert a recorded scenario event into a canonical event dict without leaking ground_truth_label
    into online inference. Preserves original timestamp deterministically.
    """
    ts_iso = normalize_timestamp(rec["timestamp"])
    rtype = rec.get("record_type", "flow").lower()
    src_ip = rec.get("src_ip")
    dst_ip = rec.get("dst_ip")
    src_port = rec.get("src_port")
    dst_port = rec.get("dst_port")
    proto = rec.get("protocol")
    flow_id = rec.get("flow_id")
    capture_id = rec.get("capture_id")
    gt_label = rec.get("ground_truth_label")  # Stored strictly for offline eval; never passed to ML

    if rtype == "suricata":
        sur = rec.get("suricata") or {}
        sig_id = str(sur.get("signature_id") or "0")
        signature = sur.get("signature") or "Suricata Alert"
        sev_num = int(sur.get("severity") or 2)
        sev_map = {1: ("HIGH", 85), 2: ("MEDIUM", 60), 3: ("LOW", 35)}
        severity, risk_score = sev_map.get(sev_num, ("MEDIUM", 60))
        payload = {
            "timestamp": ts_iso,
            "source": "suricata_eve",
            "stream_mode": stream_mode,
            "scenario_id": scenario_id,
            "capture_id": capture_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "flow_id": flow_id,
            "event_type": "alert",
            "detector_name": "suricata_ids",
            "detector_version": "suricata-eve-1.0",
            "raw_label": signature,
            "category": sur.get("category"),
            "is_attack": True,
            "confidence": None,
            "severity": severity,
            "risk_score": risk_score,
            "rule_id": sig_id,
            "rule_signature": signature,
            "evidence_ref": f"suricata://eve/sid:{sig_id}/flow:{flow_id or ts_iso}",
            "features": {},
            "explanation": {
                "method": "signature_rule",
                "summary": [f"Suricata SID {sig_id}: {signature}"],
                "category": sur.get("category"),
            },
            "raw_payload": rec,
            "ground_truth_label": gt_label,
        }
        payload["event_uid"] = compute_event_uid(payload)
        return payload

    if rtype in {"zeek_conn", "zeek_dns"}:
        kind = "dns" if rtype == "zeek_dns" else "conn"
        z = rec.get("zeek") or {}
        raw_label = f"Zeek DNS: {z.get('query', '?')}" if kind == "dns" else f"Zeek Conn: {z.get('service', 'unknown')} [{z.get('conn_state', '?')}]"
        payload = {
            "timestamp": ts_iso,
            "source": rtype,
            "stream_mode": stream_mode,
            "scenario_id": scenario_id,
            "capture_id": capture_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "flow_id": flow_id,
            "event_type": kind,
            "detector_name": f"{rtype}_context",
            "detector_version": "zeek-readonly-1.0",
            "raw_label": raw_label,
            "category": "CONTEXT",
            "is_attack": False,
            "confidence": None,
            "severity": "LOW",
            "risk_score": 0,
            "evidence_ref": f"zeek://{kind}/{flow_id or ts_iso}",
            "features": {},
            "explanation": {"method": "zeek_context", "readonly": True, "summary": [raw_label], "details": z},
            "raw_payload": rec,
            "ground_truth_label": None,
        }
        payload["event_uid"] = compute_event_uid(payload)
        return payload

    # Flow record -> pass ONLY numeric flow features to ML detector (never pass ground_truth_label!)
    features_only = dict(rec.get("features") or {})
    ml_res = ml_detector.predict(
        features_only,
        detector_mode=detector_mode,
        threshold_override=threshold_override,
    )
    if ml_res["prediction_status"] != "ok":
        payload = {
            "timestamp": ts_iso,
            "source": "ml_detector",
            "stream_mode": stream_mode,
            "scenario_id": scenario_id,
            "capture_id": capture_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": proto,
            "flow_id": flow_id,
            "event_type": "error",
            "detector_name": ml_res.get("detector_name", "ml_detector"),
            "detector_version": ml_res.get("detector_version", "unavailable"),
            "raw_label": ml_res["label"],
            "normalized_label": ml_res["label"],
            "is_attack": False,
            "confidence": None,
            "severity": "UNKNOWN",
            "risk_score": 0,
            "evidence_ref": f"flow://{capture_id or scenario_id}/{flow_id or ts_iso}",
            "features": features_only,
            "missing_fields": ml_res.get("missing_features", []),
            "explanation": {"method": ml_res["prediction_status"], "error": ml_res.get("error")},
            "raw_payload": rec,
            "ground_truth_label": gt_label,
            "prediction_status": ml_res["prediction_status"],
        }
        payload["event_uid"] = compute_event_uid(payload)
        return payload

    xai = xai_explain(
        ml_res["label"],
        ml_res["risk_score"],
        ml_res["confidence"],
        ml_res["validated_features"],
        feature_attribution=ml_res["feature_attribution"],
        attribution_method=ml_res["attribution_method"],
    )
    xai["base_model_votes"] = ml_res.get("base_model_votes", {})
    xai["attack_probability"] = ml_res.get("attack_probability")
    xai["threshold_used"] = ml_res.get("threshold_used")

    payload = {
        "timestamp": ts_iso,
        "source": "ml_detector",
        "stream_mode": stream_mode,
        "scenario_id": scenario_id,
        "capture_id": capture_id,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "flow_id": flow_id,
        "event_type": "alert" if ml_res["is_attack"] else "flow",
        "detector_name": ml_res["detector_name"],
        "detector_version": ml_res["detector_version"],
        "raw_label": ml_res["label"],
        "is_attack": ml_res["is_attack"],
        "confidence": ml_res["confidence"],
        "severity": ml_res["severity"],
        "risk_score": ml_res["risk_score"],
        "evidence_ref": f"flow://{capture_id or scenario_id}/{flow_id or ts_iso}",
        "features": features_only,
        "explanation": xai,
        "raw_payload": rec,
        "ground_truth_label": gt_label,
        "prediction_status": "ok",
    }
    payload["event_uid"] = compute_event_uid(payload)
    return payload


class HistoricalReplayEngine:
    def __init__(self):
        self.status = "idle"  # idle | running | paused | completed
        self.scenario_id: Optional[str] = None
        self.speed: float = 1.0
        self.cursor: int = 0
        self.total_events: int = 0
        self.detector_mode: Optional[str] = None
        self._task: Optional[asyncio.Task] = None
        self._ordered_records: List[Dict[str, Any]] = []
        self._scenario: Optional[Dict[str, Any]] = None
        self._session_factory: Optional[Callable[[], Session]] = None
        self._broadcast_fn: Optional[Callable] = None

    def get_state(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "scenario_id": self.scenario_id,
            "speed": self.speed,
            "cursor": self.cursor,
            "total_events": self.total_events,
            "detector_mode": self.detector_mode or ml_detector.active_detector,
        }

    def reset(self, db: Session, scenario_id: Optional[str] = None) -> Dict[str, Any]:
        if self._task and not self._task.done():
            self._task.cancel()
        self._task = None
        target_id = scenario_id or self.scenario_id

        q_ev = db.query(NetworkEvent).filter(NetworkEvent.stream_mode == "replay")
        q_inc = db.query(Incident).filter(Incident.stream_mode == "replay")
        if target_id:
            q_ev = q_ev.filter(NetworkEvent.scenario_id == target_id)
            q_inc = q_inc.filter(Incident.scenario_id == target_id)
        q_ev.delete(synchronize_session=False)
        q_inc.delete(synchronize_session=False)
        db.commit()

        self.status = "idle"
        self.cursor = 0
        return self.get_state()

    def start(
        self,
        db: Session,
        scenario_id: str,
        *,
        speed: float = 1.0,
        detector_mode: Optional[str] = None,
        session_factory: Optional[Callable[[], Session]] = None,
        broadcast_fn: Optional[Callable] = None,
        synchronous: bool = False,
    ) -> Dict[str, Any]:
        scenario = get_scenario(scenario_id)
        if not scenario:
            raise ValueError(f"Unknown scenario '{scenario_id}'")

        # Reset existing replay state for deterministic repeatability
        self.reset(db, scenario_id=scenario_id)
        ensure_scenario_assets(db, scenario)
        db.commit()

        self._scenario = scenario
        self.scenario_id = scenario_id
        self.speed = max(0.25, min(50.0, float(speed)))
        self.detector_mode = detector_mode
        self._session_factory = session_factory
        self._broadcast_fn = broadcast_fn
        self._ordered_records = sorted(
            scenario.get("events", []),
            key=lambda r: normalize_timestamp(r["timestamp"]),
        )
        self.total_events = len(self._ordered_records)
        self.cursor = 0

        if synchronous:
            self.status = "running"
            while self.cursor < self.total_events:
                self._emit_next_sync(db)
            db.commit()
            self.status = "completed"
            return self.get_state()

        self.status = "running"
        self._task = asyncio.create_task(self._run_async_loop())
        return self.get_state()

    def pause(self) -> Dict[str, Any]:
        if self.status == "running":
            self.status = "paused"
        return self.get_state()

    def resume(self) -> Dict[str, Any]:
        if self.status == "paused":
            self.status = "running"
            if self._task is None or self._task.done():
                self._task = asyncio.create_task(self._run_async_loop())
        return self.get_state()

    def set_speed(self, speed: float) -> Dict[str, Any]:
        self.speed = max(0.25, min(50.0, float(speed)))
        return self.get_state()

    def _emit_next_sync(self, db: Session) -> Optional[Dict[str, Any]]:
        if self.cursor >= self.total_events:
            self.status = "completed"
            return None
        rec = self._ordered_records[self.cursor]
        self.cursor += 1
        ev_data = evaluate_recorded_event(
            rec,
            scenario_id=self.scenario_id or "replay",
            stream_mode="replay",
            detector_mode=self.detector_mode,
        )
        ev, _, inc = persist_canonical_event(db, ev_data, auto_correlate=True)
        payload = serialize_event(ev)
        if inc is not None:
            payload["incident_uid"] = inc.incident_uid
        return payload

    async def _run_async_loop(self):
        while self.cursor < self.total_events:
            if self.status == "paused":
                await asyncio.sleep(0.1)
                continue
            if self.status != "running":
                return

            if self._session_factory is None:
                return
            db = self._session_factory()
            payload = None
            try:
                payload = self._emit_next_sync(db)
                db.commit()
            finally:
                db.close()

            if payload and self._broadcast_fn:
                await self._broadcast_fn(payload, stream_mode="replay")

            delay = max(0.02, 0.8 / self.speed)
            await asyncio.sleep(delay)

        self.status = "completed"


replay_engine = HistoricalReplayEngine()
