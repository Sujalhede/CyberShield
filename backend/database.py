import os
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker
from dotenv import load_dotenv

load_dotenv()

SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cybershield.db")


def create_db_engine(db_url: str = SQLALCHEMY_DATABASE_URL):
    engine_kwargs = {}
    if db_url.startswith("sqlite"):
        engine_kwargs["connect_args"] = {"check_same_thread": False}
    return create_engine(db_url, **engine_kwargs)


engine = create_db_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="analyst", nullable=False)  # admin | analyst | viewer
    created_at = Column(String, default=utc_now_iso, nullable=True)


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, nullable=False, index=True)
    ip_address = Column(String, unique=True, nullable=False, index=True)
    owner = Column(String, nullable=False, default="Unassigned")
    location = Column(String, nullable=False, default="Unknown")
    criticality = Column(String, nullable=False, default="medium")  # low | medium | high | critical
    os_info = Column(String, nullable=True)
    notes = Column(Text, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False)
    created_at = Column(String, default=utc_now_iso, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)

    events = relationship("NetworkEvent", back_populates="asset")
    incidents = relationship("Incident", back_populates="asset")


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    incident_uid = Column(String, unique=True, index=True, nullable=False)
    title = Column(String, nullable=False)
    status = Column(String, default="Open", nullable=False, index=True)  # Open | Investigating | Resolved | Dismissed
    severity = Column(String, default="MEDIUM", nullable=False, index=True)  # LOW | MEDIUM | HIGH | CRITICAL
    priority_score = Column(Float, default=50.0, nullable=False)
    priority_breakdown_json = Column(Text, default="{}", nullable=False)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    primary_ip = Column(String, nullable=False, index=True)
    owner = Column(String, nullable=True, index=True)
    detector_sources_json = Column(Text, default="[]", nullable=False)
    stream_mode = Column(String, default="live", nullable=False, index=True)  # live | replay | demo
    scenario_id = Column(String, nullable=True, index=True)
    correlation_window_sec = Column(Integer, default=300, nullable=False)
    correlation_summary = Column(Text, default="", nullable=False)
    first_seen = Column(String, nullable=False, index=True)
    last_seen = Column(String, nullable=False, index=True)
    event_count = Column(Integer, default=0, nullable=False)
    max_confidence = Column(Float, nullable=True)
    dismiss_reason = Column(Text, nullable=True)
    resolution_notes = Column(Text, nullable=True)
    ai_brief_json = Column(Text, nullable=True)
    created_at = Column(String, default=utc_now_iso, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)

    asset = relationship("Asset", back_populates="incidents")
    events = relationship("NetworkEvent", back_populates="incident")
    responses = relationship("ResponseRecord", back_populates="incident")
    feedback_items = relationship("AnalystFeedback", back_populates="incident")


class NetworkEvent(Base):
    __tablename__ = "network_events"
    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String, unique=True, index=True, nullable=False)
    timestamp = Column(String, nullable=False, index=True)
    ingested_at = Column(String, default=utc_now_iso, nullable=False)
    source = Column(String, nullable=False, index=True)  # ml_detector | simulator | suricata_eve | zeek_conn | zeek_dns | dpi_rule | replay | seeded_demo
    stream_mode = Column(String, default="live", nullable=False, index=True)  # live | replay | demo
    scenario_id = Column(String, nullable=True, index=True)
    capture_id = Column(String, nullable=True, index=True)
    asset_id = Column(Integer, ForeignKey("assets.id"), nullable=True, index=True)
    src_ip = Column(String, nullable=True, index=True)
    dst_ip = Column(String, nullable=True, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String, nullable=True)
    flow_id = Column(String, nullable=True, index=True)
    event_type = Column(String, default="alert", nullable=False)  # alert | flow | conn | dns
    detector_name = Column(String, nullable=True)
    detector_version = Column(String, nullable=True)
    raw_label = Column(String, nullable=True)
    normalized_label = Column(String, nullable=False, default="UNKNOWN")
    is_attack = Column(Boolean, default=False, nullable=False, index=True)
    confidence = Column(Float, nullable=True)
    severity = Column(String, default="LOW", nullable=False)
    risk_score = Column(Integer, default=0, nullable=False)
    rule_id = Column(String, nullable=True)
    rule_signature = Column(String, nullable=True)
    evidence_ref = Column(String, nullable=True)
    features_json = Column(Text, default="{}", nullable=False)
    missing_fields_json = Column(Text, default="[]", nullable=False)
    explanation_json = Column(Text, default="{}", nullable=False)
    raw_payload_json = Column(Text, default="{}", nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    correlation_reason = Column(Text, nullable=True)
    ground_truth_label = Column(String, nullable=True)  # Offline replay/eval benchmark only; never used in inference

    asset = relationship("Asset", back_populates="events")
    incident = relationship("Incident", back_populates="events")
    feedback_items = relationship("AnalystFeedback", back_populates="event")


class AnalystFeedback(Base):
    __tablename__ = "analyst_feedback"
    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("network_events.id"), nullable=False, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    analyst_email = Column(String, nullable=False, index=True)
    verdict = Column(String, nullable=False)  # confirmed | false_positive | uncertain
    note = Column(Text, nullable=True)
    created_at = Column(String, default=utc_now_iso, nullable=False)

    event = relationship("NetworkEvent", back_populates="feedback_items")
    incident = relationship("Incident", back_populates="feedback_items")


class ResponseRecord(Base):
    __tablename__ = "response_records"
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True, index=True)
    idempotency_key = Column(String, unique=True, nullable=True, index=True)
    action_type = Column(String, nullable=False)  # quarantine_ip | isolate_host | rate_limit | unblock_ip
    target_ip = Column(String, nullable=False, index=True)
    target_hostname = Column(String, nullable=True)
    status = Column(String, default="proposed", nullable=False, index=True)  # proposed | approved | rejected | simulated | released
    outcome_label = Column(String, nullable=False, default="PENDING_APPROVAL")
    is_simulated = Column(Boolean, default=True, nullable=False)
    actor = Column(String, nullable=False)
    reason = Column(Text, nullable=False, default="")
    duration_minutes = Column(Integer, default=30, nullable=False)
    expires_at = Column(String, nullable=True)
    created_at = Column(String, default=utc_now_iso, nullable=False)
    updated_at = Column(String, default=utc_now_iso, nullable=False)

    incident = relationship("Incident", back_populates="responses")


class DetectorConfig(Base):
    __tablename__ = "detector_configs"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, nullable=False, index=True)
    detector_type = Column(String, nullable=False)
    version = Column(String, nullable=False)
    thresholds_json = Column(Text, default="{}", nullable=False)
    fusion_policy_json = Column(Text, default="{}", nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    updated_by = Column(String, nullable=True)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    id = Column(Integer, primary_key=True, index=True)
    run_uid = Column(String, unique=True, nullable=False, index=True)
    dataset_id = Column(String, nullable=False)
    scenario_id = Column(String, nullable=False, index=True)
    detector_versions_json = Column(Text, default="{}", nullable=False)
    thresholds_json = Column(Text, default="{}", nullable=False)
    fusion_policy_json = Column(Text, default="{}", nullable=False)
    matching_settings_json = Column(Text, default="{}", nullable=False)
    metrics_json = Column(Text, default="{}", nullable=False)
    limitations_json = Column(Text, default="[]", nullable=False)
    is_synthetic_demo = Column(Boolean, default=False, nullable=False)
    created_by = Column(String, nullable=True)
    created_at = Column(String, default=utc_now_iso, nullable=False)


class DetectorHealthRecord(Base):
    __tablename__ = "detector_health_records"
    id = Column(Integer, primary_key=True, index=True)
    detector_name = Column(String, unique=True, nullable=False, index=True)
    model_version = Column(String, nullable=False)
    status = Column(String, default="initializing", nullable=False)  # ready | degraded | unavailable | initializing
    last_event_time = Column(String, nullable=True)
    inference_latency_ms = Column(Float, default=0.0, nullable=False)
    missing_feature_rate = Column(Float, default=0.0, nullable=False)
    failed_predictions = Column(Integer, default=0, nullable=False)
    total_predictions = Column(Integer, default=0, nullable=False)
    feature_drift_json = Column(Text, default="{}", nullable=False)
    error_message = Column(Text, nullable=True)
    updated_at = Column(String, default=utc_now_iso, nullable=False)


def ensure_schema_migrations(target_engine=engine) -> None:
    """Create missing tables and apply idempotent column migrations for existing SQLite/SQL DBs."""
    Base.metadata.create_all(bind=target_engine)
    inspector = inspect(target_engine)
    if "users" in inspector.get_table_names():
        existing_cols = {col["name"] for col in inspector.get_columns("users")}
        with target_engine.begin() as conn:
            if "role" not in existing_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR NOT NULL DEFAULT 'analyst'"))
            if "created_at" not in existing_cols:
                conn.execute(text("ALTER TABLE users ADD COLUMN created_at VARCHAR"))
            conn.execute(text("UPDATE users SET role = 'admin' WHERE lower(email) LIKE 'admin%' AND (role IS NULL OR role = 'analyst')"))


ensure_schema_migrations(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
