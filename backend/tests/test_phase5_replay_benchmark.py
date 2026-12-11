import json
import pandas as pd
import numpy as np
from preprocess_ids2018 import split_train_val_holdout


def test_deterministic_replay_and_speed_invariance(client, auth_headers):
    headers = auth_headers("analyst")

    # Run 1 at speed 0.5
    r1 = client.post(
        "/api/replay/start",
        json={"scenario_id": "college_lab", "speed": 0.5, "synchronous": True},
        headers=headers,
    )
    assert r1.status_code == 200
    assert r1.json()["status"] == "completed"
    assert r1.json()["cursor"] == r1.json()["total_events"]

    ev1 = client.get("/api/events?stream_mode=replay&scenario_id=college_lab", headers=headers).json()["events"]
    inc1 = client.get("/api/incidents?stream_mode=replay&scenario_id=college_lab", headers=headers).json()["incidents"]

    # Replay must NEVER leak into live stream
    live_ev = client.get("/api/events?stream_mode=live", headers=headers).json()["events"]
    assert len(live_ev) == 0

    # Preserved original timestamps
    assert all(e["timestamp"].startswith("2026-06-15T09:") for e in ev1)

    # Reset and run 2 at speed 20.0 -> must be 100% deterministic
    rst = client.post("/api/replay/reset", json={"scenario_id": "college_lab"}, headers=headers)
    assert rst.status_code == 200
    assert client.get("/api/events?stream_mode=replay&scenario_id=college_lab", headers=headers).json()["total"] == 0

    r2 = client.post(
        "/api/replay/start",
        json={"scenario_id": "college_lab", "speed": 20.0, "synchronous": True},
        headers=headers,
    )
    assert r2.status_code == 200
    ev2 = client.get("/api/events?stream_mode=replay&scenario_id=college_lab", headers=headers).json()["events"]
    inc2 = client.get("/api/incidents?stream_mode=replay&scenario_id=college_lab", headers=headers).json()["incidents"]

    assert [(e["event_uid"], e["timestamp"], e["normalized_label"]) for e in ev1] == [
        (e["event_uid"], e["timestamp"], e["normalized_label"]) for e in ev2
    ]
    assert [(i["title"], i["event_count"], i["priority_score"]) for i in inc1] == [
        (i["title"], i["event_count"], i["priority_score"]) for i in inc2
    ]


def test_replay_pause_resume_and_speed_controls(client, auth_headers):
    headers = auth_headers("analyst")
    # Trigger start async then pause/speed/resume/reset cleanly
    start_res = client.post(
        "/api/replay/start",
        json={"scenario_id": "college_lab", "speed": 1.0, "synchronous": False},
        headers=headers,
    )
    assert start_res.status_code == 200
    assert client.post("/api/replay/pause", headers=headers).json()["status"] == "paused"
    assert client.post("/api/replay/speed", json={"speed": 5.0}, headers=headers).json()["speed"] == 5.0
    assert client.post("/api/replay/resume", headers=headers).json()["status"] == "running"
    assert client.post("/api/replay/reset", json={"scenario_id": "college_lab"}, headers=headers).json()["status"] == "idle"


def test_hybrid_benchmark_three_modes_and_persistence(client, auth_headers):
    headers = auth_headers("analyst")
    res = client.post(
        "/api/benchmarks/run",
        json={
            "scenario_id": "hybrid_eval_campus",
            "ml_threshold": 0.65,
            "fusion_policy": "union",
            "correlation_window_sec": 300,
        },
        headers=headers,
    )
    assert res.status_code == 201
    run = res.json()
    assert run["is_synthetic_demo"] is True
    assert len(run["limitations"]) >= 2

    m = run["metrics"]
    sur = m["suricata_only"]
    ml = m["ml_only"]
    hyb = m["hybrid"]

    # Hybrid must catch both DDoS + SQLi (Suricata) + Bot (ML) = 3 of 4 GT incidents
    assert sur["incident_tp"] == 2
    assert ml["incident_tp"] == 2
    assert hyb["incident_tp"] == 3
    assert hyb["incident_recall"] > sur["incident_recall"]
    assert hyb["incident_recall"] > ml["incident_recall"]

    # Missed incident (EVAL-GT-04) reported separately from TTD
    assert hyb["time_to_detect"]["detected_incident_count"] == 3
    assert hyb["time_to_detect"]["missed_incident_count"] == 1
    assert hyb["time_to_detect"]["missed_incident_ids"] == ["EVAL-GT-04"]

    # False alert per hour reflects the benign policy alert
    assert sur["false_alerts_per_monitored_hour"] == 1.0
    assert ml["false_alerts_per_monitored_hour"] == 0.0

    # Outcome examples cover all 4 categories
    ex = m["outcome_examples"]
    assert [x["gt_id"] for x in ex["detected_by_both"]] == ["EVAL-GT-01"]
    assert [x["gt_id"] for x in ex["suricata_only"]] == ["EVAL-GT-02"]
    assert [x["gt_id"] for x in ex["ml_only"]] == ["EVAL-GT-03"]
    assert [x["gt_id"] for x in ex["detected_by_neither"]] == ["EVAL-GT-04"]

    # Saved in DB list
    runs = client.get("/api/benchmarks", headers=headers).json()["runs"]
    assert len(runs) == 1
    assert runs[0]["run_uid"] == run["run_uid"]


def test_group_split_prevents_scenario_leakage():
    df = pd.DataFrame({
        "scenario_id": ["s1"] * 10 + ["s2"] * 10 + ["s3"] * 10 + ["s4"] * 10,
        "x": np.arange(40),
    })
    tr, val, hold, strategy = split_train_val_holdout(df, group_col="scenario_id")
    assert "group_split" in strategy
    assert set(tr["scenario_id"]).isdisjoint(set(val["scenario_id"]))
    assert set(tr["scenario_id"]).isdisjoint(set(hold["scenario_id"]))
    assert set(val["scenario_id"]).isdisjoint(set(hold["scenario_id"]))
