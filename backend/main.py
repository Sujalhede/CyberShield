# main.py
import asyncio
import ipaddress
import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, ConfigDict, Field, field_validator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from agent import CyberSecurityAgent, ThreatEvent
from auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    CurrentUser,
    VALID_ROLES,
    create_access_token,
    decode_token_payload,
    get_current_user,
    get_password_hash,
    require_roles,
    verify_password,
)
from database import (
    DetectorConfig,
    DetectorHealthRecord,
    NetworkEvent,
    ResponseRecord,
    SessionLocal,
    User,
    engine,
    ensure_schema_migrations,
    get_db,
    utc_now_iso,
)
from email_service import send_high_risk_alert, send_summary_report
from event_pipeline import persist_canonical_event, serialize_event
from ml_detector import ml_detector
from predictor import AttackPredictor
from routes_events import router as events_router
from routes_health import router as health_router
from routes_incidents import router as incidents_router
from routes_responses import router as responses_router
from routes_replay_benchmark import router as replay_benchmark_router
from sim_engine import sim_engine
from sniffer_engine import sniffer_engine
from xai_engine import explain as xai_explain

limiter = Limiter(key_func=get_remote_address)
agent = CyberSecurityAgent()
attack_predictor = AttackPredictor()
is_ready = False
http_threat_count = 0
dns_threat_count = 0


def _sync_health_to_db(db: Session) -> None:
    health = ml_detector.get_health_summary()
    for det in health["detectors"]:
        rec = (
            db.query(DetectorHealthRecord)
            .filter(DetectorHealthRecord.detector_name == det["detector_name"])
            .first()
        )
        if not rec:
            rec = DetectorHealthRecord(
                detector_name=det["detector_name"],
                model_version=det["model_version"],
            )
            db.add(rec)
        rec.model_version = det["model_version"]
        rec.status = det["status"]
        rec.last_event_time = health["last_event_time"]
        rec.inference_latency_ms = health["inference_latency_ms"]
        rec.missing_feature_rate = health["missing_feature_rate"]
        rec.failed_predictions = health["failed_predictions"]
        rec.total_predictions = health["total_predictions"]
        rec.feature_drift_json = json.dumps(health["feature_drift"])
        rec.error_message = det["error"]
        rec.updated_at = utc_now_iso()
    db.commit()


def _load_active_detector_config(db: Session) -> None:
    cfg = (
        db.query(DetectorConfig)
        .filter(DetectorConfig.is_active.is_(True), DetectorConfig.name == "default_ml")
        .first()
    )
    if cfg:
        try:
            thresholds = json.loads(cfg.thresholds_json or "{}")
            ml_detector.set_thresholds(thresholds)
        except json.JSONDecodeError:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    global is_ready
    ensure_schema_migrations(engine)
    try:
        print("[INFO] Loading ML detector artifacts...", flush=True)
        await asyncio.to_thread(ml_detector.load)
        db = SessionLocal()
        try:
            agent.sync_from_db(db)
            _load_active_detector_config(db)
            _sync_health_to_db(db)
        finally:
            db.close()
        is_ready = ml_detector.active_detector != "unavailable"
        print(f"[OK] CyberShield backend initialized (active_detector={ml_detector.active_detector}).", flush=True)
    except Exception as exc:
        print(f"[ERROR] Startup detector load error: {exc}", flush=True)
        is_ready = False
    yield
    sim_engine.stop()
    sniffer_engine.stop()


app = FastAPI(title="CyberShield API", version="2.0.0", lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
if os.getenv("FRONTEND_URL"):
    allowed_origins.append(os.getenv("FRONTEND_URL"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(events_router)
app.include_router(incidents_router)
app.include_router(responses_router)
app.include_router(replay_benchmark_router)
app.include_router(health_router)


@app.get("/api/health")
def api_health_check():
    health = ml_detector.get_health_summary()
    return {
        "status": "ok",
        "version": "2.0.0",
        "detector_status": health["status"],
        "active_detector": health["active_detector"],
        "enforcement_mode": "ENFORCEMENT" if agent.enforcement_enabled else "SIMULATED_ONLY",
    }


@app.get("/health")
def health_check():
    health = ml_detector.get_health_summary()
    if health["active_detector"] != "unavailable":
        return {"status": "ready", "detector_status": health["status"], "active_detector": health["active_detector"]}
    return JSONResponse(
        status_code=503,
        content={"status": "unavailable", "detector_status": "unavailable", "error": health["detectors"][0]["error"]},
    )


@app.get("/")
def read_root():
    return {
        "message": "CyberShield Explainable Threat Investigation API",
        "ready": ml_detector.active_detector != "unavailable",
        "active_detector": ml_detector.active_detector,
    }


def predict_flow(flow_features: Dict[str, Any]) -> Dict[str, Any]:
    """
    Evaluate a flow using either an explicit DPI signature match or the validated ML detector.
    Never returns a fake BENIGN classification when the model is unavailable or inputs are invalid.
    """
    if "dpi_result" in flow_features and isinstance(flow_features["dpi_result"], dict):
        dpi = flow_features["dpi_result"]
        label = dpi.get("attack_type") or flow_features.get("force_attack_label") or "DPI_Alert"
        sev_score = float(dpi.get("severity_score") or 0.9)
        risk_score = int(round(sev_score * 100))
        xai = xai_explain(label, risk_score, None, flow_features)
        return {
            "prediction_status": "ok",
            "label": label,
            "risk_score": risk_score,
            "severity": "HIGH" if risk_score >= 75 else "MEDIUM",
            "confidence": None,
            "is_attack": True,
            "detector_name": "dpi_engine",
            "detector_version": "dpi-signatures-1.0",
            "source": "dpi_rule",
            "rule_id": f"DPI-{label}",
            "rule_signature": dpi.get("matched_pattern") or label,
            "explanation": xai["explanation"],
            "explanation_detail": xai,
            "suggested_action": xai["suggested_action"],
            "dpi_result": dpi,
            "missing_features": [],
            "invalid_features": [],
        }

    # Note: legacy sniffer port-scan heuristic produces force_attack_label without dpi_result
    if flow_features.get("force_attack_label") and flow_features.get("source") == "portscan_heuristic":
        label = str(flow_features["force_attack_label"])
        xai = xai_explain(label, 85, None, flow_features)
        return {
            "prediction_status": "ok",
            "label": label,
            "risk_score": 85,
            "severity": "HIGH",
            "confidence": None,
            "is_attack": True,
            "detector_name": "sniffer_portscan_heuristic",
            "detector_version": "heuristic-1.0",
            "source": "dpi_rule",
            "rule_id": "HEUR-PORTSCAN-10",
            "rule_signature": "Sequential multi-port probe >= 10 ports in 10s",
            "explanation": xai["explanation"],
            "explanation_detail": xai,
            "suggested_action": xai["suggested_action"],
            "missing_features": [],
            "invalid_features": [],
        }

    ml_res = ml_detector.predict(flow_features)
    if ml_res["prediction_status"] != "ok":
        return {
            **ml_res,
            "source": "ml_detector",
            "explanation": [ml_res.get("error") or "Model unavailable or invalid features"],
            "explanation_detail": {"method": ml_res["prediction_status"], "error": ml_res.get("error")},
            "suggested_action": ["Inspect Detector Health and verify required flow features before retrying"],
        }

    xai = xai_explain(
        ml_res["label"],
        ml_res["risk_score"],
        ml_res["confidence"],
        ml_res["validated_features"],
        feature_attribution=ml_res["feature_attribution"],
        attribution_method=ml_res["attribution_method"],
    )
    if ml_res.get("zero_day_flag"):
        xai["explanation"].insert(
            0,
            "Isolation Forest flagged anomalous deviation from benign baseline patterns.",
        )

    return {
        "prediction_status": "ok",
        "label": ml_res["label"],
        "raw_model_label": ml_res.get("raw_model_label"),
        "risk_score": ml_res["risk_score"],
        "severity": ml_res["severity"],
        "confidence": ml_res["confidence"],
        "attack_probability": ml_res.get("attack_probability"),
        "threshold_used": ml_res.get("threshold_used"),
        "is_attack": ml_res["is_attack"],
        "zero_day_flag": ml_res.get("zero_day_flag", False),
        "detector_name": ml_res["detector_name"],
        "detector_version": ml_res["detector_version"],
        "base_model_votes": ml_res.get("base_model_votes", {}),
        "feature_attribution": ml_res["feature_attribution"],
        "attribution_method": ml_res["attribution_method"],
        "source": "ml_detector",
        "explanation": xai["explanation"],
        "explanation_detail": xai,
        "suggested_action": xai["suggested_action"],
        "missing_features": [],
        "invalid_features": [],
        "processing_time_ms": ml_res["processing_time_ms"],
    }


# --- Schemas ---
class FlowData(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="allow")

    ip: str
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    flow_id: Optional[str] = None
    timestamp: Optional[str] = None
    Flow_Duration: Any = None
    Total_Fwd_Packets: Any = None
    Total_Backward_Packets: Any = None
    Flow_Bytes_s: Any = Field(default=None, alias="Flow_Bytes/s")
    Flow_Packets_s: Any = Field(default=None, alias="Flow_Packets/s")
    Fwd_Packet_Length_Max: Any = None
    Bwd_Packet_Length_Max: Any = None
    Flow_IAT_Mean: Any = None
    Fwd_IAT_Mean: Any = None
    Active_Mean: Any = None
    Idle_Mean: Any = None

    @field_validator("ip")
    @classmethod
    def valid_unicast_ip(cls, value: str) -> str:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("ip must be a valid IP address") from exc
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError("loopback, multicast, and unspecified IPs are not accepted")
        return str(address)


class ActionRequest(BaseModel):
    ip: str
    action: str
    duration_minutes: int = Field(default=30, ge=5, le=1440)
    reason: str = Field(default="Operator manual containment action")
    incident_id: Optional[int] = None

    @field_validator("ip")
    @classmethod
    def valid_action_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("ip must be a valid IP address") from exc

    @field_validator("action")
    @classmethod
    def valid_action(cls, value: str) -> str:
        if value not in {"block", "unblock"}:
            raise ValueError("action must be block or unblock")
        return value


class UserCreate(BaseModel):
    email: str
    password: str = Field(min_length=12, max_length=128)
    role: Optional[str] = Field(default="analyst")

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value or len(value) > 254:
            raise ValueError("email must be valid")
        return value

    @field_validator("role")
    @classmethod
    def valid_role(cls, value: Optional[str]) -> str:
        role = (value or "analyst").strip().lower()
        if role not in VALID_ROLES:
            raise ValueError(f"role must be one of {sorted(VALID_ROLES)}")
        # Self-signup cannot grant admin directly unless no admin exists yet; cap self-signup to analyst/viewer
        if role == "admin":
            return "analyst"
        return role


# --- Authenticated WebSocket manager ---
connected_clients: List[Dict[str, Any]] = []


async def broadcast(data: Dict[str, Any], stream_mode: str = "live"):
    payload = {**data, "stream_mode": data.get("stream_mode", stream_mode)}
    message = json.dumps(payload)
    for client_entry in connected_clients[:]:
        ws = client_entry["ws"]
        subscribed_mode = client_entry.get("stream_mode", "live")
        if subscribed_mode != "all" and subscribed_mode != payload["stream_mode"]:
            continue
        try:
            await ws.send_text(message)
        except Exception:
            if client_entry in connected_clients:
                connected_clients.remove(client_entry)


@app.post("/signup", status_code=status.HTTP_201_CREATED)
@limiter.limit("30/hour")
def signup(request: Request, user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")

    hashed_password = get_password_hash(user.password)
    new_user = User(email=user.email, hashed_password=hashed_password, role=user.role or "analyst")
    db.add(new_user)
    db.commit()
    return {"message": "User created successfully", "email": new_user.email, "role": new_user.role}


@app.post("/login")
@limiter.limit("30/minute")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    email = form_data.username.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.email, "role": user.role},
        expires_delta=access_token_expires,
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "email": user.email,
        "role": user.role,
    }


@app.get("/api/auth/me")
def get_me(current_user: CurrentUser = Depends(get_current_user)):
    return {"email": current_user.email, "role": current_user.role}


@app.post("/predict")
async def predict(
    flow: FlowData,
    background_tasks: BackgroundTasks,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    agent.expire_blocks()
    flow_dict = flow.model_dump(by_alias=True)
    # Remove None values so extract_and_validate_features catches omitted fields clearly
    cleaned_flow = {k: v for k, v in flow_dict.items() if v is not None}

    result = await asyncio.to_thread(predict_flow, cleaned_flow)
    pred_status = result.get("prediction_status", "ok")

    if pred_status == "unavailable":
        _sync_health_to_db(db)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "prediction_status": "unavailable",
                "error": result.get("error"),
                "detector_name": result.get("detector_name"),
            },
        )
    if pred_status in {"invalid_input", "error"}:
        _sync_health_to_db(db)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "prediction_status": pred_status,
                "error": result.get("error"),
                "missing_features": result.get("missing_features", []),
                "invalid_features": result.get("invalid_features", []),
            },
        )

    from importers import normalize_timestamp
    timestamp = normalize_timestamp(flow.timestamp) if flow.timestamp else utc_now_iso()
    is_quarantined = flow.ip in agent.blocked_ips
    result["ip"] = flow.ip
    result["timestamp"] = timestamp
    result["quarantined"] = is_quarantined

    if result["is_attack"]:
        threat = ThreatEvent(
            ip=flow.ip,
            risk_score=result["risk_score"],
            attack_type=result["label"],
            timestamp=timestamp,
            confidence=result["confidence"] if result["confidence"] is not None else 0.9,
        )
        forecast = attack_predictor.record_attack(flow.ip, result["label"])
        if forecast:
            agent.pre_block_port(flow.ip, forecast["predicted_attack"])
            result["forecast"] = forecast

        action_result = agent.observe(threat)
        result["agent_action"] = action_result

        if result["severity"] == "HIGH":
            email_recipient = os.getenv("EMAIL_SENDER")
            if email_recipient:
                background_tasks.add_task(
                    send_high_risk_alert,
                    email_recipient,
                    flow.ip,
                    result["label"],
                    result["risk_score"],
                    timestamp,
                )

    ev, _, inc = persist_canonical_event(
        db,
        {
            "event_uid": f"live-{uuid.uuid4().hex[:24]}",
            "timestamp": timestamp,
            "source": result.get("source", "ml_detector"),
            "stream_mode": "live",
            "src_ip": flow.ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "flow_id": flow.flow_id,
            "event_type": "alert" if result["is_attack"] else "flow",
            "detector_name": result.get("detector_name"),
            "detector_version": result.get("detector_version"),
            "raw_label": result["label"],
            "is_attack": result["is_attack"],
            "confidence": result.get("confidence"),
            "severity": result["severity"],
            "risk_score": result["risk_score"],
            "rule_id": result.get("rule_id"),
            "rule_signature": result.get("rule_signature"),
            "evidence_ref": f"flow://live/{flow.ip}/{timestamp}",
            "features": {k: v for k, v in cleaned_flow.items() if k not in {"ip", "dst_ip", "src_port", "dst_port", "protocol", "flow_id", "timestamp"}},
            "explanation": result.get("explanation_detail", {}),
            "raw_payload": cleaned_flow,
        },
        auto_correlate=True,
    )
    _sync_health_to_db(db)
    db.commit()

    serialized = serialize_event(ev)
    serialized["explanation_summary"] = result.get("explanation", [])
    serialized["suggested_action"] = result.get("suggested_action", [])
    if result.get("agent_action"):
        serialized["agent_action"] = result["agent_action"]
    if inc is not None:
        serialized["incident_uid"] = inc.incident_uid

    await broadcast(serialized, stream_mode="live")
    return serialized


@app.get("/logs")
def get_logs(
    limit: int = 50,
    attack_only: bool = False,
    stream_mode: str = Query(default="live"),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    limit = max(1, min(limit, 500))
    q = db.query(NetworkEvent)
    if stream_mode != "all":
        q = q.filter(NetworkEvent.stream_mode == stream_mode)
    if attack_only:
        q = q.filter(NetworkEvent.is_attack.is_(True))
    rows = q.order_by(NetworkEvent.timestamp.desc(), NetworkEvent.id.desc()).limit(limit).all()
    logs = [serialize_event(r) for r in rows]
    return {"logs": logs, "count": len(logs), "stream_mode": stream_mode}


@app.get("/stats")
def get_stats(
    stream_mode: str = Query(default="live"),
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    agent.expire_blocks()
    q = db.query(NetworkEvent)
    if stream_mode != "all":
        q = q.filter(NetworkEvent.stream_mode == stream_mode)
    total = q.count()
    attacks = q.filter(NetworkEvent.is_attack.is_(True)).count()
    blocked = len(agent.blocked_ips)
    ratio = (attacks / total * 100) if total > 0 else 0.0

    if ratio > 40:
        threat_level = "HIGH"
    elif ratio > 15:
        threat_level = "MEDIUM"
    else:
        threat_level = "LOW"

    return {
        "total_flows": total,
        "attacks_detected": attacks,
        "ips_blocked": blocked,
        "threat_level": threat_level,
        "http_threats": http_threat_count,
        "dns_threats": dns_threat_count,
        "recommended_blocks": len([a for a in agent.action_log if a.get("decision") == "RECOMMEND_BLOCK"]),
        "response_mode": "ENFORCEMENT" if agent.enforcement_enabled else "SIMULATED_ONLY (DETECT-ONLY)",
        "stream_mode": stream_mode,
    }


@app.post("/action")
def manual_action(
    req: ActionRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if req.action == "block":
        try:
            agent._block_ip(
                req.ip,
                req.duration_minutes,
                reason=req.reason,
                simulate_only=not agent.enforcement_enabled,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        is_sim = not agent.enforcement_enabled
        exp = agent.block_expirations.get(req.ip)
        rec = ResponseRecord(
            incident_id=req.incident_id,
            action_type="quarantine_ip",
            target_ip=req.ip,
            status="simulated" if is_sim else "approved",
            outcome_label="SIMULATED_ONLY - Recorded in IP Jail (host firewall unchanged)" if is_sim else "ENFORCED",
            is_simulated=is_sim,
            actor=current_user.email,
            reason=req.reason,
            duration_minutes=req.duration_minutes,
            expires_at=exp.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if exp else None,
        )
        db.add(rec)
        db.commit()
        status_text = (
            "IP recorded in simulated IP Jail (detect-only mode; host firewall unchanged)"
            if is_sim
            else "IP blocked"
        )
        return {
            "status": status_text,
            "ip": req.ip,
            "is_simulated": is_sim,
            "enforcement_enabled": agent.enforcement_enabled,
            "response_id": rec.id,
        }
    elif req.action == "unblock":
        agent.release_ip(req.ip)
        active_recs = (
            db.query(ResponseRecord)
            .filter(ResponseRecord.target_ip == req.ip, ResponseRecord.status.in_(["simulated", "approved"]))
            .all()
        )
        for rec in active_recs:
            rec.status = "released"
            rec.outcome_label = f"RELEASED by {current_user.email}"
            rec.updated_at = utc_now_iso()
        db.commit()
        return {"status": "IP released from simulated IP Jail", "ip": req.ip, "is_simulated": not agent.enforcement_enabled}

    raise HTTPException(status_code=400, detail="Unknown action")


@app.get("/actions")
def get_actions(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(ResponseRecord).order_by(ResponseRecord.id.desc()).limit(100).all()
    persisted = [
        {
            "id": r.id,
            "timestamp": r.created_at,
            "ip": r.target_ip,
            "action_type": r.action_type,
            "decision": r.status.upper(),
            "outcome_label": r.outcome_label,
            "is_simulated": r.is_simulated,
            "actor": r.actor,
            "reason": r.reason,
        }
        for r in rows
    ]
    return {"actions": persisted or agent.action_log[-100:]}


@app.post("/api/system/scan")
async def system_scan(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    await asyncio.sleep(0.3)
    health = ml_detector.get_health_summary()
    return {
        "status": "Health Check Complete",
        "detector_status": health["status"],
        "active_detector": health["active_detector"],
    }


@app.post("/api/system/clear")
async def clear_system_logs(
    stream_mode: str = Query(default="live"),
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if stream_mode == "all":
        db.query(NetworkEvent).delete()
    else:
        db.query(NetworkEvent).filter(NetworkEvent.stream_mode == stream_mode).delete()
    for ip in list(agent.blocked_ips):
        agent.release_ip(ip)
    agent.action_log = []
    db.commit()
    return {"status": f"Cleared events for stream_mode={stream_mode}"}


@app.post("/api/send_summary")
def generate_and_send_summary(
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    total_events = db.query(NetworkEvent).filter(NetworkEvent.stream_mode == "live").count()
    total_attacks = db.query(NetworkEvent).filter(NetworkEvent.stream_mode == "live", NetworkEvent.is_attack.is_(True)).count()
    stats = {
        "total_events": total_events,
        "total_attacks": total_attacks,
        "blocked_ips": len(agent.blocked_ips),
        "threat_breakdown": {},
        "max_risk": 100 if total_attacks else 0,
    }
    email_sender = os.getenv("EMAIL_SENDER")
    email_password = os.getenv("EMAIL_PASSWORD")
    if not email_sender or not email_password:
        return {"error": "EMAIL_SENDER / EMAIL_PASSWORD not configured in .env.", "stats": stats}
    success = send_summary_report(current_user.email, stats)
    if success:
        return {"message": f"Summary report sent to {current_user.email}.", "stats": stats}
    return {"error": f"Failed to send report to {current_user.email}.", "stats": stats}


class SimSpeed(BaseModel):
    speed: float


async def sim_callback(flow_dict: Dict[str, Any]):
    try:
        ip = flow_dict.get("ip", "Unknown")
        agent.expire_blocks()

        # Run real ML detector or DPI/heuristic on the flow (do not silently bypass ML on simulator flows)
        cleaned = dict(flow_dict)
        if cleaned.get("source") != "portscan_heuristic" and "dpi_result" not in cleaned:
            cleaned.pop("force_attack_label", None)

        result = await asyncio.to_thread(predict_flow, cleaned)
        if result.get("prediction_status") != "ok":
            return

        timestamp = utc_now_iso()
        if result["is_attack"]:
            global http_threat_count, dns_threat_count
            lbl = result.get("label", "")
            if "WebAttack" in lbl or "HTTP" in lbl:
                http_threat_count += 1
            elif "DNS" in lbl:
                dns_threat_count += 1

            threat = ThreatEvent(
                ip=ip,
                risk_score=result["risk_score"],
                attack_type=lbl,
                timestamp=timestamp,
                confidence=result["confidence"] if result["confidence"] is not None else 0.9,
            )
            action_res = agent.observe(threat)
            result["agent_action"] = action_res

        db = SessionLocal()
        try:
            ev, _, inc = persist_canonical_event(
                db,
                {
                    "event_uid": f"sim-{uuid.uuid4().hex[:24]}",
                    "timestamp": timestamp,
                    "source": "simulator" if "dpi_result" not in cleaned else "dpi_rule",
                    "stream_mode": "live",
                    "src_ip": ip,
                    "dst_ip": flow_dict.get("dst_ip"),
                    "src_port": flow_dict.get("sport"),
                    "dst_port": flow_dict.get("dport"),
                    "event_type": "alert" if result["is_attack"] else "flow",
                    "detector_name": result.get("detector_name"),
                    "detector_version": result.get("detector_version"),
                    "raw_label": result["label"],
                    "is_attack": result["is_attack"],
                    "confidence": result.get("confidence"),
                    "severity": result["severity"],
                    "risk_score": result["risk_score"],
                    "rule_id": result.get("rule_id"),
                    "rule_signature": result.get("rule_signature"),
                    "evidence_ref": f"sim://{ip}/{timestamp}",
                    "features": cleaned,
                    "explanation": result.get("explanation_detail", {}),
                    "raw_payload": flow_dict,
                },
                auto_correlate=True,
            )
            db.commit()
            payload = serialize_event(ev)
            if result.get("agent_action"):
                payload["agent_action"] = result["agent_action"]
            if inc is not None:
                payload["incident_uid"] = inc.incident_uid
            await broadcast(payload, stream_mode="live")
        finally:
            db.close()
    except Exception as exc:
        print(f"[WARN] sim_callback error: {exc}")


@app.post("/api/simulator/start")
async def start_sim(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    if ml_detector.active_detector == "unavailable":
        return JSONResponse(status_code=503, content={"error": "ML detector unavailable"})
    sim_engine.start(callback=sim_callback)
    return {"status": "Simulator started", "is_running": sim_engine.is_running}


@app.post("/api/simulator/stop")
async def stop_sim(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    sim_engine.stop()
    return {"status": "Simulator stopped", "is_running": sim_engine.is_running}


@app.post("/api/simulator/speed")
def set_sim_speed(req: SimSpeed, current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    sim_engine.set_speed(req.speed)
    return {"status": "Speed updated", "speed": sim_engine.speed_multiplier}


@app.get("/api/simulator/status")
def get_sim_status(current_user: CurrentUser = Depends(get_current_user)):
    return {"is_running": sim_engine.is_running, "speed_multiplier": sim_engine.speed_multiplier}


@app.post("/api/sniffer/start")
async def start_sniffer(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    if ml_detector.active_detector == "unavailable":
        return JSONResponse(status_code=503, content={"error": "ML detector unavailable"})
    try:
        if sim_engine.is_running:
            sim_engine.stop()
        sniffer_engine.start(callback=sim_callback)
        return {"status": "Live sniffer started", "is_running": sniffer_engine.is_running}
    except Exception as exc:
        return JSONResponse(status_code=500, content={"error": str(exc)})


@app.post("/api/sniffer/stop")
async def stop_sniffer(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    sniffer_engine.stop()
    return {"status": "Live sniffer stopped", "is_running": sniffer_engine.is_running}


@app.get("/api/sniffer/status")
def get_sniffer_status(current_user: CurrentUser = Depends(get_current_user)):
    return {"is_running": sniffer_engine.is_running, "supported": True}


@app.get("/api/jail")
def get_jail_status(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    agent.expire_blocks()
    agent.sync_from_db(db)
    jail_list = []
    for ip in sorted(agent.blocked_ips):
        expires_at = agent.block_expirations.get(ip)
        is_sim = agent.block_simulated.get(ip, True)
        jail_list.append({
            "ip": ip,
            "reason": agent.block_reasons.get(ip, "Simulated Quarantine"),
            "expires_at": expires_at.isoformat() if expires_at else None,
            "is_simulated": is_sim,
            "enforcement_label": "SIMULATED_ONLY (No OS firewall rule)" if is_sim else "OS_FIREWALL_BLOCKED",
        })
    return {"jail": jail_list, "enforcement_enabled": agent.enforcement_enabled}


@app.websocket("/ws/stream")
async def websocket_stream(ws: WebSocket, token: Optional[str] = None, stream_mode: str = "live"):
    if not token:
        await ws.close(code=1008, reason="Authentication required")
        return
    try:
        payload = decode_token_payload(token)
        email = str(payload["sub"]).strip().lower()
        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == email).first()
            if not user:
                await ws.close(code=1008, reason="Account not found")
                return
            role = (user.role or "viewer").lower()
        finally:
            db.close()
    except HTTPException:
        await ws.close(code=1008, reason="Invalid credentials")
        return

    if role not in VALID_ROLES:
        await ws.close(code=1008, reason="Insufficient permissions")
        return

    await ws.accept()
    entry = {"ws": ws, "email": email, "role": role, "stream_mode": stream_mode}
    connected_clients.append(entry)
    try:
        while True:
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        if entry in connected_clients:
            connected_clients.remove(entry)
