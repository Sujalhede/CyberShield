from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from auth import CurrentUser, get_current_user, require_roles
from benchmark_engine import VALID_FUSION_POLICIES, run_hybrid_benchmark, serialize_benchmark_run
from database import BenchmarkRun, get_db
from replay_engine import load_scenarios, replay_engine

router = APIRouter(prefix="/api", tags=["replay", "benchmarks"])


class ReplayStartRequest(BaseModel):
    scenario_id: str = Field(default="college_lab")
    speed: float = Field(default=1.0, ge=0.25, le=50.0)
    detector_mode: Optional[str] = None
    synchronous: bool = False


class ReplaySpeedRequest(BaseModel):
    speed: float = Field(..., ge=0.25, le=50.0)


class ReplayResetRequest(BaseModel):
    scenario_id: Optional[str] = None


class BenchmarkRunRequest(BaseModel):
    scenario_id: str = Field(default="hybrid_eval_campus")
    detector_mode: Optional[str] = None
    ml_threshold: float = Field(default=0.65, ge=0.05, le=0.99)
    fusion_policy: str = Field(default="union")
    correlation_window_sec: int = Field(default=300, ge=10, le=3600)


@router.get("/replay/scenarios")
def list_replay_scenarios(current_user: CurrentUser = Depends(get_current_user)):
    scenarios = load_scenarios()
    return {
        "scenarios": [
            {
                "scenario_id": s["scenario_id"],
                "name": s["name"],
                "description": s["description"],
                "is_synthetic_demo": s.get("is_synthetic_demo", True),
                "monitored_hours": s.get("monitored_hours", 1.0),
                "event_count": len(s.get("events", [])),
                "ground_truth_incident_count": len(s.get("ground_truth_incidents", [])),
                "assets": s.get("assets", []),
            }
            for s in scenarios
        ]
    }


@router.get("/replay/status")
def get_replay_status(current_user: CurrentUser = Depends(get_current_user)):
    return replay_engine.get_state()


@router.post("/replay/start")
async def start_replay(
    req: ReplayStartRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    from main import SessionLocal, broadcast

    try:
        state = replay_engine.start(
            db,
            req.scenario_id,
            speed=req.speed,
            detector_mode=req.detector_mode,
            session_factory=SessionLocal,
            broadcast_fn=broadcast,
            synchronous=req.synchronous,
        )
        return state
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/replay/pause")
async def pause_replay(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    return replay_engine.pause()


@router.post("/replay/resume")
async def resume_replay(current_user: CurrentUser = Depends(require_roles("admin", "analyst"))):
    return replay_engine.resume()


@router.post("/replay/speed")
async def update_replay_speed(
    req: ReplaySpeedRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
):
    return replay_engine.set_speed(req.speed)


@router.post("/replay/reset")
async def reset_replay(
    req: Optional[ReplayResetRequest] = None,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    return replay_engine.reset(db, scenario_id=req.scenario_id if req else None)


@router.get("/benchmarks")
def list_benchmarks(
    current_user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(BenchmarkRun).order_by(BenchmarkRun.id.desc()).limit(50).all()
    return {"runs": [serialize_benchmark_run(r) for r in rows], "count": len(rows)}


@router.post("/benchmarks/run", status_code=201)
def trigger_benchmark_run(
    req: BenchmarkRunRequest,
    current_user: CurrentUser = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if req.fusion_policy not in VALID_FUSION_POLICIES:
        raise HTTPException(
            status_code=400,
            detail=f"fusion_policy must be one of {sorted(VALID_FUSION_POLICIES)}",
        )
    try:
        run = run_hybrid_benchmark(
            db,
            scenario_id=req.scenario_id,
            detector_mode=req.detector_mode,
            ml_threshold=req.ml_threshold,
            fusion_policy=req.fusion_policy,
            correlation_window_sec=req.correlation_window_sec,
            created_by=current_user.email,
        )
        return run
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
