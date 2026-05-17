# main.py
import asyncio
import joblib
import json
import hashlib
import os
from datetime import datetime, timedelta
from fastapi import FastAPI, BackgroundTasks, WebSocket, WebSocketDisconnect, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from agent import CyberSecurityAgent, ThreatEvent
from database import get_db, User, Base, engine
from auth import verify_password, get_password_hash, create_access_token, verify_token, ACCESS_TOKEN_EXPIRE_MINUTES
from blockchain import store_log_on_chain
from email_service import send_summary_report
from sim_engine import sim_engine
from xai_engine import explain as xai_explain

from fastapi.responses import JSONResponse

app = FastAPI(title="CyberShield API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# Initialize agent
agent = CyberSecurityAgent()

# Global state - ONE source of truth
model = scaler = le = features = None
is_ready = False

@app.on_event("startup")
async def load_models_on_startup():
    global model, scaler, le, features, is_ready
    try:
        print("[INFO] Loading ML models in background thread...", flush=True)
        model    = await asyncio.to_thread(joblib.load, 'models/rf_model.pkl')
        scaler   = await asyncio.to_thread(joblib.load, 'models/scaler.pkl')
        le       = await asyncio.to_thread(joblib.load, 'models/label_encoder.pkl')
        features = await asyncio.to_thread(joblib.load, 'models/features.pkl')
        is_ready = True
        print("[OK] All systems operational. Backend is READY.", flush=True)
    except Exception as e:
        print(f"[ERROR] Model load failed: {e}", flush=True)
        is_ready = False

@app.get("/health")
def health_check():
    if is_ready:
        return {"status": "ready"}
    return JSONResponse(status_code=503, content={"status": "loading"})

@app.get("/")
def read_root():
    return {"message": "CyberShield API", "ready": is_ready}


import numpy as np

def predict_flow(flow_features: dict) -> dict:
    if model is None:
        return {'label': 'BENIGN', 'risk_score': 0, 'severity': 'LOW', 'confidence': 1.0, 'is_attack': False}
    
    X = np.array([[flow_features.get(f, 0) for f in features]])
    X_scaled = scaler.transform(X)

    pred_class = model.predict(X_scaled)[0]
    prob       = model.predict_proba(X_scaled)[0]
    confidence = float(prob.max())
    label      = le.inverse_transform([pred_class])[0]

    is_attack  = label != 'BENIGN'
    risk_score = int(confidence * 100) if is_attack else int((1 - confidence) * 30)

    if risk_score > 70:
        severity = 'HIGH'
    elif risk_score > 40:
        severity = 'MEDIUM'
    else:
        severity = 'LOW'

    xai = xai_explain(label, risk_score, confidence, flow_features)

    return {
        'label':            label,
        'risk_score':       risk_score,
        'severity':         severity,
        'confidence':       confidence,
        'is_attack':        is_attack,
        'explanation':      xai['explanation'],
        'suggested_action': xai['suggested_action'],
    }

# In-memory log store (replace with MongoDB later)
logs_store    = []
actions_store = []

# --- Schemas ---
class FlowData(BaseModel):
    ip:                     str
    Flow_Duration:          float = 0
    Total_Fwd_Packets:      float = 0
    Total_Backward_Packets: float = 0
    Flow_Bytes_s:           float = Field(0, alias="Flow_Bytes/s")
    Flow_Packets_s:         float = Field(0, alias="Flow_Packets/s")
    Fwd_Packet_Length_Max:  float = 0
    Bwd_Packet_Length_Max:  float = 0
    Flow_IAT_Mean:          float = 0
    Fwd_IAT_Mean:           float = 0
    Active_Mean:            float = 0
    Idle_Mean:              float = 0

class ActionRequest(BaseModel):
    ip:     str
    action: str

class UserCreate(BaseModel):
    email: str
    password: str

# --- WebSocket manager ---
connected_clients = []

async def broadcast(data: dict):
    message = json.dumps(data)
    for client in connected_clients[:]:
        try:
            await client.send_text(message)
        except:
            connected_clients.remove(client)

# --- Endpoints ---

@app.get("/")
def root():
    return {"message": "CyberShield API is running"}

@app.post("/signup", status_code=status.HTTP_201_CREATED)
def signup(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = get_password_hash(user.password)
    new_user = User(email=user.email, hashed_password=hashed_password)
    db.add(new_user)
    db.commit()
    return {"message": "User created successfully"}

@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form_data.username).first()
    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.email}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/predict")
async def predict(flow: FlowData, background_tasks: BackgroundTasks, current_user: str = Depends(verify_token), db: Session = Depends(get_db)):
    if model is None:
        return {"error": "Model not loaded. Run model_training.py first."}

    flow_dict = flow.dict(by_alias=True)
    result    = await asyncio.to_thread(predict_flow, flow_dict)
    result['ip']        = flow.ip
    timestamp = datetime.utcnow().isoformat()
    result['timestamp'] = timestamp

    # Run through agent if attack detected
    if result['is_attack']:
        threat = ThreatEvent(
            ip          = flow.ip,
            risk_score  = result['risk_score'],
            attack_type = result['label'],
            timestamp   = result['timestamp'],
            confidence  = result['confidence']
        )
        action_result        = agent.observe(threat)
        result['agent_action'] = action_result
        actions_store.append(action_result)
        
        # TRIGGER 2: Blockchain Log
        log_hash_input = f"{flow.ip}-{result['label']}-{result['risk_score']}-{timestamp}"
        log_hash = hashlib.sha256(log_hash_input.encode()).hexdigest()
        background_tasks.add_task(store_log_on_chain, log_hash)

    # Save to in-memory log
    logs_store.append(result)
    if len(logs_store) > 500:
        logs_store.pop(0)

    # Broadcast to dashboard
    await broadcast(result)
    return result

@app.get("/logs")
def get_logs(limit: int = 50, attack_only: bool = False, current_user: str = Depends(verify_token)):
    data = logs_store[-limit:]
    if attack_only:
        data = [l for l in data if l.get('is_attack')]
    return {'logs': list(reversed(data)), 'count': len(data)}

@app.get("/stats")
def get_stats(current_user: str = Depends(verify_token)):
    total   = len(logs_store)
    attacks = len([l for l in logs_store if l.get('is_attack')])
    blocked = len(agent.blocked_ips)
    ratio   = (attacks / total * 100) if total > 0 else 0

    if ratio > 40:
        threat_level = 'HIGH'
    elif ratio > 15:
        threat_level = 'MEDIUM'
    else:
        threat_level = 'LOW'

    return {
        'total_flows':       total,
        'attacks_detected':  attacks,
        'ips_blocked':       blocked,
        'threat_level':      threat_level
    }

@app.post("/action")
def manual_action(req: ActionRequest, current_user: str = Depends(verify_token)):
    if req.action == 'block':
        agent.blocked_ips.add(req.ip)
        return {'status': 'IP blocked', 'ip': req.ip}
    elif req.action == 'unblock':
        agent.blocked_ips.discard(req.ip)
        return {'status': 'IP unblocked', 'ip': req.ip}
    return {'status': 'Unknown action'}

@app.get("/actions")
def get_actions(current_user: str = Depends(verify_token)):
    return {'actions': agent.action_log[-100:]}

@app.post("/api/system/scan")
async def system_scan(current_user: str = Depends(verify_token)):
    # Mock a system scan process
    await asyncio.sleep(2) 
    return {"status": "Scan Complete", "threats_found": 0, "integrity": "100%"}

@app.post("/api/system/clear")
async def clear_system_logs(current_user: str = Depends(verify_token)):
    global logs_store
    logs_store = []
    agent.action_log = []
    agent.blocked_ips = set()
    return {"status": "System Logs Cleared"}

@app.post("/api/send_summary")
def generate_and_send_summary(current_user: str = Depends(verify_token)):
    total_events = len(logs_store)
    total_attacks = len([l for l in logs_store if l.get('is_attack')])
    # Find actions where the agent's decision was 'BLOCK_IP'
    blocked_actions = [a for a in agent.action_log if a.get('decision') == 'BLOCK_IP']
    
    threat_breakdown = {}
    blocked_ips_uncounted = {a['ip'] for a in blocked_actions}
    
    # Extract the attack type directly from the action log
    for action in blocked_actions:
        ip = action.get('ip')
        if ip in blocked_ips_uncounted:
            threat = action.get('attack_type', 'Unknown')
            threat_breakdown[threat] = threat_breakdown.get(threat, 0) + 1
            blocked_ips_uncounted.remove(ip)
            
    max_risk = max([l.get('risk_score', 0) for l in logs_store], default=0)

    stats = {
        "total_events": total_events,
        "total_attacks": total_attacks,
        "blocked_ips": len(set(a['ip'] for a in blocked_actions)),
        "threat_breakdown": threat_breakdown,
        "max_risk": max_risk
    }

    email_sender = os.getenv("EMAIL_SENDER")
    email_password = os.getenv("EMAIL_PASSWORD")
    if not email_sender or not email_password:
        return {"error": "EMAIL_SENDER / EMAIL_PASSWORD not configured in .env."}

    # Send report to the logged-in user's email (from JWT token)
    recipient = current_user  # current_user IS the user's email address
    success = send_summary_report(recipient, stats)
    
    if success:
        return {"message": f"Summary report sent to {recipient}.", "stats": stats}
    else:
        return {"error": f"Failed to send report to {recipient}. Check Gmail App Password in .env.", "stats": stats}

class SimSpeed(BaseModel):
    speed: float

async def sim_callback(flow_dict):
    try:
        result = await asyncio.to_thread(predict_flow, flow_dict)
        ip = flow_dict.get('ip', 'Unknown')
        result['ip'] = ip
        timestamp = datetime.utcnow().isoformat()
        result['timestamp'] = timestamp
        
        if result['is_attack']:
            threat = ThreatEvent(
                ip=ip, risk_score=result['risk_score'], attack_type=result['label'],
                timestamp=timestamp, confidence=result['confidence']
            )
            action_res = agent.observe(threat)
            result['agent_action'] = action_res
            actions_store.append(action_res)
            
        logs_store.append(result)
        if len(logs_store) > 500:
            logs_store.pop(0)
        await broadcast(result)
    except Exception as e:
        print(f"[WARN] sim_callback error: {e}")

@app.post("/api/simulator/start")
async def start_sim(current_user: str = Depends(verify_token)):
    if not is_ready:
        return JSONResponse(status_code=503, content={"error": "Backend not ready. Models still loading."})
    sim_engine.start(callback=sim_callback)
    return {"status": "Simulator started", "is_running": sim_engine.is_running}

@app.post("/api/simulator/stop")
async def stop_sim(current_user: str = Depends(verify_token)):
    sim_engine.stop()
    return {"status": "Simulator stopped", "is_running": sim_engine.is_running}

@app.post("/api/simulator/speed")
def set_sim_speed(req: SimSpeed, current_user: str = Depends(verify_token)):
    sim_engine.set_speed(req.speed)
    return {"status": "Speed updated", "speed": sim_engine.speed_multiplier}

@app.get("/api/simulator/status")
def get_sim_status(current_user: str = Depends(verify_token)):
    return {
        "is_running": sim_engine.is_running,
        "speed_multiplier": sim_engine.speed_multiplier
    }

@app.get("/api/jail")
def get_jail_status(current_user: str = Depends(verify_token)):
    jail_list = []
    for ip in agent.blocked_ips:
        reason = "Manual Block"
        for a in reversed(agent.action_log):
            if a.get('ip') == ip and a.get('decision') == 'BLOCK_IP':
                reason = a.get('attack_type', "Unknown")
                break
        jail_list.append({"ip": ip, "reason": reason})
    return {"jail": jail_list}

@app.websocket("/ws/stream")
async def websocket_stream(ws: WebSocket, token: str = None):
    # Optional: verify token if provided
    await ws.accept()
    connected_clients.append(ws)
    try:
        while True:
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        if ws in connected_clients:
            connected_clients.remove(ws)