import json
from database import AnalystFeedback, NetworkEvent
from ml_detector import ml_detector


def test_simulated_response_audit_and_idempotency(client, auth_headers):
    headers = auth_headers("analyst")

    eve = json.dumps({
        "timestamp": "2026-06-15T15:00:00Z",
        "event_type": "alert",
        "src_ip": "185.220.101.14",
        "dest_ip": "10.20.4.14",
        "alert": {"signature_id": 2001219, "signature": "ET SCAN Potential SSH Scan", "severity": 1},
    })
    imp = client.post("/api/import/suricata", json={"content": eve, "stream_mode": "live"}, headers=headers).json()
    inc_id = imp["incident_ids"][0]

    # 1. Propose containment twice with same idempotency_key -> second is deduplicated
    p1 = client.post(
        "/api/responses/propose",
        json={
            "incident_id": inc_id,
            "action_type": "quarantine_ip",
            "target_ip": "185.220.101.14",
            "reason": "High severity SSH scan against Lab-PC-14",
            "idempotency_key": "idem-resp-001",
        },
        headers=headers,
    )
    assert p1.status_code == 201
    assert p1.json()["deduplicated"] is False
    resp_id = p1.json()["response"]["id"]
    assert p1.json()["response"]["status"] == "proposed"
    assert p1.json()["response"]["is_simulated"] is True

    p2 = client.post(
        "/api/responses/propose",
        json={
            "incident_id": inc_id,
            "action_type": "quarantine_ip",
            "target_ip": "185.220.101.14",
            "reason": "High severity SSH scan against Lab-PC-14",
            "idempotency_key": "idem-resp-001",
        },
        headers=headers,
    )
    assert p2.status_code == 201
    assert p2.json()["deduplicated"] is True
    assert p2.json()["response"]["id"] == resp_id

    # 2. Approving without reason fails 400
    bad_dec = client.post(
        f"/api/responses/{resp_id}/decision",
        json={"decision": "approve", "reason": "  "},
        headers=headers,
    )
    assert bad_dec.status_code == 400

    # 3. Approving with reason -> transitions cleanly to simulated and populates simulated IP Jail
    ok_dec = client.post(
        f"/api/responses/{resp_id}/decision",
        json={"decision": "approve", "reason": "Confirmed hostile scanner; apply simulated quarantine"},
        headers=headers,
    )
    assert ok_dec.status_code == 200
    r_data = ok_dec.json()["response"]
    assert r_data["status"] == "simulated"
    assert r_data["is_simulated"] is True
    assert "SIMULATED_ONLY" in r_data["outcome_label"]
    assert r_data["actor"] == "analyst@test.local"

    # Repeated approval is idempotent
    repeat_dec = client.post(
        f"/api/responses/{resp_id}/decision",
        json={"decision": "approve", "reason": "Confirmed hostile scanner; apply simulated quarantine"},
        headers=headers,
    )
    assert repeat_dec.status_code == 200
    assert repeat_dec.json()["deduplicated"] is True

    jail = client.get("/api/jail", headers=headers).json()["jail"]
    assert any(j["ip"] == "185.220.101.14" and j["is_simulated"] is True for j in jail)

    # 4. Separate rejection path
    p_rej = client.post(
        "/api/responses/propose",
        json={
            "incident_id": inc_id,
            "action_type": "rate_limit",
            "target_ip": "185.220.101.14",
            "reason": "Optional rate limit check",
        },
        headers=headers,
    ).json()["response"]
    rej = client.post(
        f"/api/responses/{p_rej['id']}/decision",
        json={"decision": "reject", "reason": "Quarantine already simulated"},
        headers=headers,
    )
    assert rej.status_code == 200
    assert rej.json()["response"]["status"] == "rejected"


def test_analyst_feedback_separated_from_ground_truth(client, auth_headers, test_db):
    headers = auth_headers("analyst")
    eve = json.dumps({
        "timestamp": "2026-06-15T15:05:00Z",
        "event_type": "alert",
        "src_ip": "198.51.100.33",
        "dest_ip": "10.20.4.14",
        "ground_truth_label": "BENIGN",
        "alert": {"signature_id": 2011111, "signature": "Benign Test Pattern", "severity": 3},
    })
    imp = client.post("/api/import/suricata", json={"content": eve, "stream_mode": "replay"}, headers=headers).json()
    ev_id = imp["events"][0]["id"]

    fb = client.post(
        f"/api/events/{ev_id}/feedback",
        json={"verdict": "false_positive", "note": "Normal lab apt-get mirror"},
        headers=headers,
    )
    assert fb.status_code == 201
    assert fb.json()["ground_truth_label_untouched"] is True

    SessionCls, _ = test_db
    s = SessionCls()
    try:
        ev = s.query(NetworkEvent).filter(NetworkEvent.id == ev_id).first()
        fb_row = s.query(AnalystFeedback).filter(AnalystFeedback.event_id == ev_id).first()
        assert ev.ground_truth_label == "BENIGN"
        assert fb_row.verdict == "false_positive"
    finally:
        s.close()


def test_threshold_preview_isolated_until_saved(client, auth_headers):
    analyst_h = auth_headers("analyst")
    viewer_h = auth_headers("viewer")
    before = ml_detector.thresholds["global_attack_threshold"]

    # Preview does NOT mutate active threshold
    prev = client.post(
        "/api/thresholds/preview",
        json={"threshold": 0.35},
        headers=viewer_h,
    )
    assert prev.status_code == 200
    body = prev.json()
    assert body["saved"] is False
    assert body["preview"]["threshold"] == 0.35
    assert ml_detector.thresholds["global_attack_threshold"] == before

    # Viewer cannot save thresholds
    assert client.post("/api/thresholds/save", json={"global_attack_threshold": 0.35}, headers=viewer_h).status_code == 403

    # Analyst saves explicitly
    saved = client.post("/api/thresholds/save", json={"global_attack_threshold": 0.72}, headers=analyst_h)
    assert saved.status_code == 200
    assert saved.json()["saved"] is True
    assert ml_detector.thresholds["global_attack_threshold"] == 0.72
