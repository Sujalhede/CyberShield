import os
import sys
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.chdir(BACKEND_DIR)

import database
import main as app_main
from auth import create_access_token, get_password_hash
from ml_detector import ml_detector


@pytest.fixture()
def test_db(tmp_path):
    db_file = tmp_path / "test_cybershield.db"
    db_url = f"sqlite:///{db_file}"
    test_engine = create_engine(db_url, connect_args={"check_same_thread": False})
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    database.ensure_schema_migrations(test_engine)

    # Swap SessionLocal used by websocket / background helpers
    orig_main_session = app_main.SessionLocal
    orig_db_session = database.SessionLocal
    app_main.SessionLocal = TestSessionLocal
    database.SessionLocal = TestSessionLocal

    def override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app_main.app.dependency_overrides[database.get_db] = override_get_db
    # Also override the imported reference in main and routes
    app_main.app.dependency_overrides[app_main.get_db] = override_get_db

    # Ensure ML detector is loaded cleanly
    ml_detector.total_predictions = 0
    ml_detector.failed_predictions = 0
    ml_detector.missing_feature_requests = 0
    ml_detector.recent_feature_window.clear()
    ml_detector.load()

    # Reset agent state between tests
    app_main.agent.blocked_ips.clear()
    app_main.agent.block_expirations.clear()
    app_main.agent.block_reasons.clear()
    app_main.agent.block_simulated.clear()
    app_main.agent.action_log.clear()

    # Seed test users (admin, analyst, viewer)
    s = TestSessionLocal()
    try:
        for email, role in [
            ("admin@test.local", "admin"),
            ("analyst@test.local", "analyst"),
            ("viewer@test.local", "viewer"),
        ]:
            s.add(
                database.User(
                    email=email,
                    hashed_password=get_password_hash("StrongTestPass123!"),
                    role=role,
                )
            )
        s.commit()
    finally:
        s.close()

    yield TestSessionLocal, test_engine

    app_main.app.dependency_overrides.clear()
    app_main.SessionLocal = orig_main_session
    database.SessionLocal = orig_db_session
    test_engine.dispose()


@pytest.fixture()
def client(test_db):
    with TestClient(app_main.app) as tc:
        yield tc


@pytest.fixture()
def auth_headers(test_db):
    def _make(role: str = "analyst"):
        email = f"{role}@test.local"
        token = create_access_token({"sub": email, "role": role})
        return {"Authorization": f"Bearer {token}"}

    return _make
