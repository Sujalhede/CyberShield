import json
from starlette.websockets import WebSocketDisconnect
import pytest

from database import NetworkEvent
from ml_detector import ml_detector


SURICATA_SAMPLE = "\n".join([
    json.dumps({
        "timestamp": "2026-06-15T10:00:00.123456+0000",
        "event_type": "alert",
        "src_ip": "185.220.101.14",
        "src_port": 51234,
        "dest_ip": "10.20.4.14",
        "dest_port": 22,
        "proto": "TCP",
        "flow_id": 900123,
        "alert": {
            "signature_id": 2001219,
            "signature": "ET SCAN Potential SSH Scan",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    }),
    json.dumps({
        "timestamp": "2026-06-15T10:01:00Z",
        "event_type": "alert",
        "src_ip": "185.220.101.14",
        "dest_ip": "10.20.4.14",
        # Intentionally omit src_port, dest_port, flow_id to verify missing_fields preservation
        "alert": {
            "signature_id": 2100498,
            "signature": "GPL ATTACK_RESPONSE id check returned root",
            "severity": 1,
        },
    }),
    json.dumps({"timestamp": "2026-06-15T10:01:05Z", "event_type": "stats", "stats": {}}),
    "{invalid json line",
])


ZEEK_CONN_TSV = "\n".join([
    "#separator \\x09",
    "#set_separator\t,",
    "#empty_field\t(empty)",
    "#unset_field\t-",
    "#path\tconn",
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state",
    "1781517605.500000\tCZeekConn001\t10.20.4.14\t49812\t185.220.101.14\t4444\ttcp\t-\t12.4\tSF",
])


ZEEK_DNS_JSON = json.dumps({
    "ts": 1781517610.0,
    "uid": "CZeekDns001",
    "id.orig_h": "10.20.4.14",
    "id.orig_p": 55110,
    "id.resp_h": "10.20.0.2",
    "id.resp_p": 53,
    "proto": "udp",
    "query": "xkcd91a.badc2.example",
    "qtype_name": "A",
    "rcode_name": "NXDOMAIN",
})


def test_suricata_import_deduplication_and_missing_fields(client, auth_headers, test_db):
    headers = auth_headers("analyst")
    res1 = client.post(
        "/api/import/suricata",
        json={"content": SURICATA_SAMPLE, "stream_mode": "live"},
        headers=headers,
    )
    assert res1.status_code == 200
    body1 = res1.json()
    assert body1["imported_count"] == 2
    assert body1["deduplicated_count"] == 0
    assert body1["skipped_non_alerts"] == 1
    assert len(body1["errors"]) == 1  # invalid json line reported cleanly

    # Second identical import must deduplicate cleanly
    res2 = client.post(
        "/api/import/suricata",
        json={"content": SURICATA_SAMPLE, "stream_mode": "live"},
        headers=headers,
    )
    assert res2.status_code == 200
    body2 = res2.json()
    assert body2["imported_count"] == 0
    assert body2["deduplicated_count"] == 2

    # Check missing fields explicitly preserved on the second alert
    SessionCls, _ = test_db
    s = SessionCls()
    try:
        events = s.query(NetworkEvent).order_by(NetworkEvent.id.asc()).all()
        assert len(events) == 2
        assert events[0].timestamp.endswith("Z")
        missing_second = json.loads(events[1].missing_fields_json)
        assert "src_port" in missing_second
        assert "dst_port" in missing_second
        assert "flow_id" in missing_second
    finally:
        s.close()


def test_zeek_readonly_import_tsv_and_json(client, auth_headers):
    headers = auth_headers("analyst")
    res_conn = client.post(
        "/api/import/zeek",
        json={"content": ZEEK_CONN_TSV, "log_kind": "auto", "stream_mode": "live"},
        headers=headers,
    )
    assert res_conn.status_code == 200
    b1 = res_conn.json()
    assert b1["readonly"] is True
    assert b1["log_kind"] == "conn"
    assert b1["imported_count"] == 1
    assert b1["events"][0]["is_attack"] is False

    res_dns = client.post(
        "/api/import/zeek",
        json={"content": ZEEK_DNS_JSON, "log_kind": "dns", "stream_mode": "live"},
        headers=headers,
    )
    assert res_dns.status_code == 200
    b2 = res_dns.json()
    assert b2["imported_count"] == 1
    assert b2["events"][0]["source"] == "zeek_dns"
    assert b2["events"][0]["is_attack"] is False


def test_stream_mode_isolation_and_persistence(client, auth_headers, test_db):
    headers = auth_headers("analyst")
    eve_replay = json.dumps({
        "timestamp": "2026-06-15T12:00:00Z",
        "event_type": "alert",
        "src_ip": "198.51.100.50",
        "dest_ip": "10.20.4.14",
        "alert": {"signature_id": 9991, "signature": "Replay Test Alert", "severity": 2},
    })
    eve_demo = json.dumps({
        "timestamp": "2026-06-15T12:05:00Z",
        "event_type": "alert",
        "src_ip": "203.0.113.77",
        "dest_ip": "10.20.4.14",
        "alert": {"signature_id": 9992, "signature": "Demo Test Alert", "severity": 2},
    })
    assert client.post("/api/import/suricata", json={"content": eve_replay, "stream_mode": "replay"}, headers=headers).status_code == 200
    assert client.post("/api/import/suricata", json={"content": eve_demo, "stream_mode": "demo"}, headers=headers).status_code == 200

    live_logs = client.get("/logs?stream_mode=live", headers=headers).json()
    replay_logs = client.get("/logs?stream_mode=replay", headers=headers).json()
    demo_logs = client.get("/logs?stream_mode=demo", headers=headers).json()

    assert live_logs["count"] == 0
    assert replay_logs["count"] == 1
    assert demo_logs["count"] == 1
    assert replay_logs["logs"][0]["raw_label"] == "Replay Test Alert"
    assert demo_logs["logs"][0]["raw_label"] == "Demo Test Alert"


def test_auth_rbac_and_websocket_authentication(client, auth_headers):
    # Unauthenticated REST rejected
    assert client.get("/logs").status_code == 401
    assert client.get("/api/events").status_code == 401

    # Viewer can read, but cannot mutate/import/predict
    viewer_h = auth_headers("viewer")
    assert client.get("/logs", headers=viewer_h).status_code == 200
    assert client.post("/api/import/suricata", json={"content": "{}"}, headers=viewer_h).status_code == 403

    # Unauthenticated / invalid WebSocket closed with 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/ws/stream"):
            pass
    assert exc_info.value.code == 1008

    with pytest.raises(WebSocketDisconnect) as exc_bad:
        with client.websocket_connect("/ws/stream?token=invalid.jwt.token"):
            pass
    assert exc_bad.value.code == 1008

    # Valid WebSocket accepted
    token = auth_headers("analyst")["Authorization"].split(" ", 1)[1]
    with client.websocket_connect(f"/ws/stream?token={token}") as ws:
        assert ws is not None


def test_predict_feature_validation_and_unavailable_status(client, auth_headers):
    headers = auth_headers("analyst")

    # 1. Missing required features -> 422, NEVER BENIGN
    bad_payload = {"ip": "185.220.101.14", "Flow_Duration": 1200.0}
    res_missing = client.post("/predict", json=bad_payload, headers=headers)
    assert res_missing.status_code == 422
    detail = res_missing.json()["detail"]
    assert detail["prediction_status"] == "invalid_input"
    assert "Total_Fwd_Packets" in detail["missing_features"]

    # 2. Valid flow features -> 200 with attribution & explicit confidence
    valid_ddos = {
        "ip": "185.220.101.14",
        "dst_ip": "10.20.4.14",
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
    res_ok = client.post("/predict", json=valid_ddos, headers=headers)
    assert res_ok.status_code == 200
    body = res_ok.json()
    assert body["is_attack"] is True
    assert body["normalized_label"] == "DDoS"
    assert body["explanation"]["attribution_method"] == "tree_path_attribution"
    assert len(body["explanation"]["feature_attribution"]) > 0

    # 3. Unavailable detector -> 503, NEVER BENIGN
    orig_rf = ml_detector.rf_model
    orig_active = ml_detector.active_detector
    try:
        ml_detector.rf_model = None
        ml_detector.active_detector = "unavailable"
        res_unavail = client.post("/predict", json=valid_ddos, headers=headers)
        assert res_unavail.status_code == 503
        assert res_unavail.json()["detail"]["prediction_status"] == "unavailable"
    finally:
        ml_detector.rf_model = orig_rf
        ml_detector.active_detector = orig_active
