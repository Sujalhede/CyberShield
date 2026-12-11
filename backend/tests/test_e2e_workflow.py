def test_end_to_end_college_lab_to_benchmark_workflow(client, auth_headers):
    """
    Full end-to-end verification:
    1. Seed/replay the College Lab scenario
    2. Open the grouped Lab-PC-14 incident
    3. Inspect supporting rule evidence, ML attribution, Zeek context, and AI brief
    4. Submit a simulated response (proposed -> approved -> simulated) and dismiss benign Lab-PC-02 alert
    5. Run and compare the 3 detector modes (suricata_only, ml_only, hybrid) on the benchmark page
    """
    headers = auth_headers("analyst")

    # 1. Seed College Lab demo
    seed_res = client.post("/api/demo/college-lab", headers=headers)
    assert seed_res.status_code == 200
    seed_data = seed_res.json()
    lab14_id = seed_data["lab_pc_14_incident_id"]
    benign_id = seed_data["dismissible_benign_incident_id"]
    assert lab14_id is not None and benign_id is not None

    # 2. Open grouped Lab-PC-14 incident
    detail = client.get(f"/api/incidents/{lab14_id}", headers=headers)
    assert detail.status_code == 200
    d = detail.json()
    assert d["incident"]["asset"]["hostname"] == "Lab-PC-14"
    assert d["incident"]["priority_breakdown"]["asset_criticality"] == "high"

    # 3. Inspect rule vs model evidence, Zeek context, and grounded AI brief
    assert len(d["rule_evidence"]) >= 1
    assert len(d["model_evidence"]) >= 1
    assert d["model_evidence"][0]["attribution_method"] == "tree_path_attribution"
    assert len(d["context_evidence"]) >= 1
    assert d["ai_brief"]["provider"] == "deterministic_grounded"
    assert len(d["ai_brief"]["cited_event_ids"]) == len(d["timeline"])

    # 4. Submit a new simulated response (isolate_host) and approve -> simulated
    prop = client.post(
        "/api/responses/propose",
        json={
            "incident_id": lab14_id,
            "action_type": "isolate_host",
            "target_ip": "10.20.4.14",
            "target_hostname": "Lab-PC-14",
            "reason": "E2E verification: isolate Lab-PC-14 pending SSH log audit",
            "idempotency_key": "e2e-lab14-isolate",
        },
        headers=headers,
    )
    assert prop.status_code == 201
    resp_id = prop.json()["response"]["id"]

    dec = client.post(
        f"/api/responses/{resp_id}/decision",
        json={"decision": "approve", "reason": "Approved by IT admin for E2E verification"},
        headers=headers,
    )
    assert dec.status_code == 200
    assert dec.json()["response"]["status"] == "simulated"
    assert dec.json()["response"]["is_simulated"] is True

    # Dismiss benign Lab-PC-02 incident
    dis = client.patch(
        f"/api/incidents/{benign_id}/workflow",
        json={"status": "Dismissed", "reason": "Verified apt update on Lab-PC-02"},
        headers=headers,
    )
    assert dis.status_code == 200
    assert dis.json()["incident"]["status"] == "Dismissed"

    # 5. Compare all three detector modes on the hybrid benchmark
    bm = client.post(
        "/api/benchmarks/run",
        json={
            "scenario_id": "hybrid_eval_campus",
            "ml_threshold": 0.65,
            "fusion_policy": "union",
        },
        headers=headers,
    )
    assert bm.status_code == 201
    m = bm.json()["metrics"]
    assert m["hybrid"]["incident_recall"] > m["suricata_only"]["incident_recall"]
    assert m["hybrid"]["incident_recall"] > m["ml_only"]["incident_recall"]
    assert len(m["outcome_examples"]["ml_only"]) == 1
    assert len(m["outcome_examples"]["suricata_only"]) == 1
    assert len(m["outcome_examples"]["detected_by_both"]) == 1
    assert len(m["outcome_examples"]["detected_by_neither"]) == 1
