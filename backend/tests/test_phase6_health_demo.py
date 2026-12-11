def test_detector_health_drift_and_warnings(client, auth_headers):
    headers = auth_headers("analyst")

    # Trigger valid prediction + invalid prediction to verify telemetry
    client.post("/predict", json={"ip": "185.220.101.14", "Flow_Duration": 100.0}, headers=headers)
    client.post(
        "/predict",
        json={
            "ip": "185.220.101.14",
            "Flow_Duration": 2500.0,
            "Total_Fwd_Packets": 25000.0,
            "Total_Backward_Packets": 5000.0,
            "Flow_Bytes/s": 750000.0,
            "Flow_Packets/s": 6000.0,
            "Fwd_Packet_Length_Max": 1450.0,
            "Bwd_Packet_Length_Max": 1450.0,
            "Flow_IAT_Mean": 40.0,
            "Fwd_IAT_Mean": 30.0,
            "Active_Mean": 400.0,
            "Idle_Mean": 1500.0,
        },
        headers=headers,
    )

    h = client.get("/api/detector-health", headers=headers)
    assert h.status_code == 200
    body = h.json()
    assert body["model_version"] != "unavailable"
    assert body["total_predictions"] >= 2
    assert body["failed_predictions"] >= 1
    assert body["missing_feature_rate"] > 0
    assert body["feature_drift"]["reference_available"] is True
    assert len(body["feature_drift"]["features"]) > 0
    assert body["incomplete_evidence"] is True
    assert len(body["warnings"]) >= 1


def test_college_lab_seed_and_end_to_end_investigation(client, auth_headers):
    headers = auth_headers("analyst")

    # 1. Seed College Lab demo twice -> idempotent
    s1 = client.post("/api/demo/college-lab", headers=headers)
    assert s1.status_code == 200
    d1 = s1.json()
    assert d1["is_synthetic_demo"] is True
    assert d1["stream_mode"] == "demo"
    assert d1["lab_pc_14_incident_id"] is not None
    assert d1["dismissible_benign_incident_id"] is not None

    s2 = client.post("/api/demo/college-lab", headers=headers)
    assert s2.status_code == 200
    assert s2.json()["created_events"] == 0

    # 2. Open grouped Lab-PC-14 incident & inspect evidence
    lab14_id = d1["lab_pc_14_incident_id"]
    detail = client.get(f"/api/incidents/{lab14_id}", headers=headers).json()
    assert detail["incident"]["asset"]["hostname"] == "Lab-PC-14"
    assert len(detail["rule_evidence"]) >= 1
    assert len(detail["model_evidence"]) >= 1
    assert len(detail["context_evidence"]) >= 1
    assert len(detail["responses"]) >= 1
    assert detail["responses"][0]["is_simulated"] is True

    # 3. Dismiss the benign Lab-PC-02 incident with reason
    benign_id = d1["dismissible_benign_incident_id"]
    dis = client.patch(
        f"/api/incidents/{benign_id}/workflow",
        json={"status": "Dismissed", "reason": "Verified apt-get package mirror check on Lab-PC-02"},
        headers=headers,
    )
    assert dis.status_code == 200
    assert dis.json()["incident"]["status"] == "Dismissed"
