import json


def test_asset_inventory_and_priority_impact(client, auth_headers):
    headers = auth_headers("analyst")

    # Create a critical asset for Lab-PC-14
    res = client.post(
        "/api/assets",
        json={
            "hostname": "Lab-PC-14",
            "ip_address": "10.20.4.14",
            "owner": "CS Teaching Lab",
            "location": "Engineering Hall Room 204",
            "criticality": "critical",
        },
        headers=headers,
    )
    assert res.status_code == 201
    asset = res.json()
    assert asset["hostname"] == "Lab-PC-14"
    assert asset["criticality"] == "critical"

    # Send a Suricata alert + ML prediction targeting 10.20.4.14 within 300s -> must group into ONE incident
    eve = json.dumps({
        "timestamp": "2026-06-15T14:00:00Z",
        "event_type": "alert",
        "src_ip": "185.220.101.14",
        "dest_ip": "10.20.4.14",
        "dest_port": 22,
        "proto": "TCP",
        "flow_id": "flow-lab14-1",
        "alert": {"signature_id": 2001219, "signature": "ET SCAN Potential SSH Scan", "severity": 2},
    })
    imp = client.post("/api/import/suricata", json={"content": eve, "stream_mode": "live"}, headers=headers)
    assert imp.status_code == 200

    ml_flow = {
        "ip": "185.220.101.14",
        "dst_ip": "10.20.4.14",
        "flow_id": "flow-lab14-2",
        "timestamp": "2026-06-15T14:00:45Z",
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
    }
    pred = client.post("/predict", json=ml_flow, headers=headers)
    assert pred.status_code == 200

    # Check incidents list: correlated into 1 incident for Lab-PC-14, plus an unrelated alert stays separate
    eve_other = json.dumps({
        "timestamp": "2026-06-15T14:02:00Z",
        "event_type": "alert",
        "src_ip": "198.51.100.99",
        "dest_ip": "10.20.9.99",
        "flow_id": "flow-other-1",
        "alert": {"signature_id": 2009999, "signature": "ET POLICY Suspicious User-Agent", "severity": 3},
    })
    assert client.post("/api/import/suricata", json={"content": eve_other, "stream_mode": "live"}, headers=headers).status_code == 200

    incs = client.get("/api/incidents?stream_mode=live", headers=headers).json()["incidents"]
    assert len(incs) == 2

    lab_inc = next(i for i in incs if i["primary_ip"] == "10.20.4.14")
    other_inc = next(i for i in incs if i["primary_ip"] == "10.20.9.99")
    assert lab_inc["priority_score"] > other_inc["priority_score"]
    assert lab_inc["priority_breakdown"]["asset_criticality"] == "critical"
    assert lab_inc["priority_breakdown"]["multi_detector_corroboration"] is True

    # Open detail page payload
    detail = client.get(f"/api/incidents/{lab_inc['id']}", headers=headers).json()
    assert len(detail["rule_evidence"]) == 1
    assert len(detail["model_evidence"]) == 1
    assert detail["model_evidence"][0]["attribution_method"] == "tree_path_attribution"
    assert len(detail["model_evidence"][0]["heuristic_checks"]) > 0
    assert detail["model_evidence"][0]["confidence"] is not None
    assert detail["incident"]["severity"] != detail["model_evidence"][0]["confidence"]

    # Deterministic AI brief cites stored event IDs
    brief = detail["ai_brief"]
    assert brief["provider"] == "deterministic_grounded"
    assert brief["readonly"] is True
    assert len(brief["cited_event_ids"]) == 2
    assert all("event_id" in c for c in brief["timeline_claims"])


def test_incident_workflow_and_dismiss_reason(client, auth_headers):
    headers = auth_headers("analyst")
    eve = json.dumps({
        "timestamp": "2026-06-15T14:10:00Z",
        "event_type": "alert",
        "src_ip": "203.0.113.20",
        "dest_ip": "10.20.4.20",
        "alert": {"signature_id": 2010001, "signature": "Benign Health Probe Trigger", "severity": 3},
    })
    imp = client.post("/api/import/suricata", json={"content": eve, "stream_mode": "live"}, headers=headers).json()
    inc_id = imp["incident_ids"][0]

    # Acknowledge -> Investigating
    r1 = client.patch(
        f"/api/incidents/{inc_id}/workflow",
        json={"status": "Investigating", "owner": "analyst@test.local"},
        headers=headers,
    )
    assert r1.status_code == 200
    assert r1.json()["incident"]["status"] == "Investigating"
    assert r1.json()["incident"]["owner"] == "analyst@test.local"

    # Dismissing without reason must fail 400
    r_bad = client.patch(
        f"/api/incidents/{inc_id}/workflow",
        json={"status": "Dismissed", "reason": "   "},
        headers=headers,
    )
    assert r_bad.status_code == 400

    # Dismissing with reason succeeds
    r2 = client.patch(
        f"/api/incidents/{inc_id}/workflow",
        json={"status": "Dismissed", "reason": "Authorized campus vulnerability scan"},
        headers=headers,
    )
    assert r2.status_code == 200
    assert r2.json()["incident"]["status"] == "Dismissed"
    assert "Authorized campus" in r2.json()["incident"]["dismiss_reason"]
