import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


SURICATA_SEVERITY_MAP = {
    1: ("HIGH", 85),
    2: ("MEDIUM", 60),
    3: ("LOW", 35),
}


def normalize_timestamp(ts_value: Any) -> str:
    """
    Normalize ISO8601, Suricata (+0000), or epoch timestamps into UTC ISO8601 (%Y-%m-%dT%H:%M:%S.%fZ).
    Raises ValueError on malformed non-empty timestamps.
    """
    if ts_value is None or ts_value == "":
        raise ValueError("Missing timestamp")

    if isinstance(ts_value, (int, float)):
        dt = datetime.fromtimestamp(float(ts_value), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    raw = str(ts_value).strip()
    if not raw:
        raise ValueError("Empty timestamp")

    # Numeric epoch as string (e.g. Zeek ts "1718440000.123456")
    try:
        epoch = float(raw)
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        pass

    candidate = raw
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    # Handle Suricata +0000 / -0500 without colon
    if len(candidate) >= 5 and (candidate[-5] in ("+", "-")) and candidate[-4:].isdigit():
        candidate = candidate[:-5] + candidate[-5:-2] + ":" + candidate[-2:]

    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise ValueError(f"Unparseable timestamp: {raw}") from exc

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "" or val == "-":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _parse_json_or_jsonl(raw_text: str) -> Tuple[List[Tuple[int, Any]], List[Dict[str, Any]]]:
    stripped = raw_text.strip()
    if not stripped:
        return [], [{"line": 0, "error": "Input payload is empty"}]

    records: List[Tuple[int, Any]] = []
    errors: List[Dict[str, Any]] = []

    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if not isinstance(parsed, list):
                return [], [{"line": 1, "error": "JSON root must be an array or JSON lines"}]
            for idx, item in enumerate(parsed, start=1):
                records.append((idx, item))
            return records, errors
        except json.JSONDecodeError as exc:
            return [], [{"line": 1, "error": f"Invalid JSON array: {exc}"}]

    for idx, line in enumerate(raw_text.splitlines(), start=1):
        line_s = line.strip()
        if not line_s:
            continue
        try:
            records.append((idx, json.loads(line_s)))
        except json.JSONDecodeError as exc:
            errors.append({"line": idx, "error": f"Invalid JSON: {exc}"})
    return records, errors


def parse_suricata_eve(
    raw_text: str,
    *,
    stream_mode: str = "live",
    scenario_id: Optional[str] = None,
    capture_id: Optional[str] = None,
    source_label: str = "suricata_eve",
) -> Dict[str, Any]:
    """
    Parse recorded Suricata EVE JSON / JSONL alerts into canonical event payloads.
    Preserves missing fields explicitly and reports line-level errors without dropping valid lines.
    """
    records, errors = _parse_json_or_jsonl(raw_text)
    events: List[Dict[str, Any]] = []
    skipped_non_alerts = 0

    for line_no, rec in records:
        if not isinstance(rec, dict):
            errors.append({"line": line_no, "error": "Record must be a JSON object"})
            continue

        event_type = str(rec.get("event_type") or "").lower()
        if event_type and event_type != "alert":
            skipped_non_alerts += 1
            continue
        if "alert" not in rec or not isinstance(rec.get("alert"), dict):
            if not event_type:
                errors.append({"line": line_no, "error": "Missing 'alert' object in Suricata EVE record"})
            else:
                skipped_non_alerts += 1
            continue

        try:
            ts_iso = normalize_timestamp(rec.get("timestamp"))
        except ValueError as exc:
            errors.append({"line": line_no, "error": str(exc)})
            continue

        alert = rec["alert"]
        src_ip = rec.get("src_ip")
        dst_ip = rec.get("dest_ip") or rec.get("dst_ip")
        src_port = _safe_int(rec.get("src_port"))
        dst_port = _safe_int(rec.get("dest_port") if rec.get("dest_port") is not None else rec.get("dst_port"))
        proto = rec.get("proto") or rec.get("protocol")
        flow_id = str(rec["flow_id"]) if rec.get("flow_id") is not None else None
        sig_id = str(alert["signature_id"]) if alert.get("signature_id") is not None else None
        signature = alert.get("signature") or alert.get("category") or "Suricata Alert"
        category = alert.get("category") or signature
        sev_num = _safe_int(alert.get("severity"))
        severity, risk_score = SURICATA_SEVERITY_MAP.get(sev_num or 2, ("MEDIUM", 60))

        missing_fields: List[str] = []
        for field_name, val in [
            ("src_ip", src_ip),
            ("dst_ip", dst_ip),
            ("src_port", src_port),
            ("dst_port", dst_port),
            ("proto", proto),
            ("flow_id", flow_id),
            ("alert.signature_id", sig_id),
            ("alert.category", alert.get("category")),
        ]:
            if val is None or val == "":
                missing_fields.append(field_name)

        if not src_ip and not dst_ip:
            errors.append({"line": line_no, "error": "Record missing both src_ip and dest_ip"})
            continue

        evidence_ref = rec.get("evidence_ref") or (
            f"suricata://eve/sid:{sig_id or 'unknown'}/flow:{flow_id or f'line-{line_no}'}"
        )

        # Preserve any ground truth label only for offline evaluation/replay records
        gt_label = rec.get("ground_truth_label")

        events.append(
            {
                "timestamp": ts_iso,
                "source": source_label,
                "stream_mode": stream_mode,
                "scenario_id": scenario_id or rec.get("scenario_id"),
                "capture_id": capture_id or rec.get("capture_id"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": str(proto).upper() if proto else None,
                "flow_id": flow_id,
                "event_type": "alert",
                "detector_name": "suricata_ids",
                "detector_version": str(rec.get("suricata_version") or "suricata-eve-1.0"),
                "raw_label": signature,
                "category": category,
                "is_attack": True,
                "confidence": None,  # Rule alerts do not pretend to be ML probability
                "severity": severity,
                "risk_score": risk_score,
                "rule_id": sig_id,
                "rule_signature": signature,
                "evidence_ref": evidence_ref,
                "features": {},
                "missing_fields": missing_fields,
                "explanation": {
                    "method": "signature_rule",
                    "summary": [f"Suricata signature SID {sig_id or 'N/A'}: {signature}"],
                    "category": category,
                    "suricata_severity": sev_num,
                    "app_proto": rec.get("app_proto"),
                    "http": rec.get("http"),
                    "dns": rec.get("dns"),
                },
                "raw_payload": rec,
                "ground_truth_label": gt_label,
            }
        )

    return {
        "events": events,
        "errors": errors,
        "skipped_non_alerts": skipped_non_alerts,
        "total_lines_parsed": len(records),
    }


def _parse_zeek_tsv(raw_text: str) -> Tuple[Optional[str], List[Tuple[int, Dict[str, Any]]], List[Dict[str, Any]]]:
    separator = "\t"
    unset_field = "-"
    empty_field = "(empty)"
    path_name: Optional[str] = None
    fields: List[str] = []
    rows: List[Tuple[int, Dict[str, Any]]] = []
    errors: List[Dict[str, Any]] = []

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        if line.startswith("#"):
            if line.startswith("#separator "):
                sep_token = line.split(" ", 1)[1].strip()
                if sep_token.startswith("\\x"):
                    try:
                        separator = bytes.fromhex(sep_token[2:]).decode("utf-8")
                    except ValueError:
                        separator = "\t"
            elif line.startswith("#unset_field"):
                parts = line.split(separator)
                if len(parts) > 1:
                    unset_field = parts[1]
            elif line.startswith("#empty_field"):
                parts = line.split(separator)
                if len(parts) > 1:
                    empty_field = parts[1]
            elif line.startswith("#path"):
                parts = line.split(separator)
                if len(parts) > 1:
                    path_name = parts[1].strip().lower()
            elif line.startswith("#fields"):
                fields = line.split(separator)[1:]
            continue

        if not fields:
            errors.append({"line": line_no, "error": "Zeek TSV data line appeared before #fields header"})
            continue

        values = line.split(separator)
        if len(values) != len(fields):
            errors.append(
                {
                    "line": line_no,
                    "error": f"Zeek column mismatch: expected {len(fields)} fields, got {len(values)}",
                }
            )
            continue

        row_dict: Dict[str, Any] = {}
        for k, v in zip(fields, values):
            if v == unset_field:
                row_dict[k] = None
            elif v == empty_field:
                row_dict[k] = ""
            else:
                row_dict[k] = v
        rows.append((line_no, row_dict))

    return path_name, rows, errors


def parse_zeek_logs(
    raw_text: str,
    log_kind: str = "auto",
    *,
    stream_mode: str = "live",
    scenario_id: Optional[str] = None,
    capture_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Read-only Zeek conn.log and dns.log importer (supports both JSON lines and Zeek TSV).
    Produces read-only context events (`is_attack=False`) to enrich incident timelines.
    """
    stripped = raw_text.lstrip()
    records: List[Tuple[int, Dict[str, Any]]] = []
    errors: List[Dict[str, Any]] = []
    detected_kind = log_kind.lower()

    if stripped.startswith("#"):
        tsv_path, tsv_rows, tsv_errors = _parse_zeek_tsv(raw_text)
        records.extend(tsv_rows)
        errors.extend(tsv_errors)
        if detected_kind == "auto" and tsv_path in {"conn", "dns"}:
            detected_kind = tsv_path
    else:
        parsed, json_errors = _parse_json_or_jsonl(raw_text)
        errors.extend(json_errors)
        for line_no, item in parsed:
            if isinstance(item, dict):
                records.append((line_no, item))
            else:
                errors.append({"line": line_no, "error": "Zeek record must be a JSON object"})

    events: List[Dict[str, Any]] = []
    for line_no, rec in records:
        kind = detected_kind
        if kind == "auto":
            if "query" in rec or "qtype_name" in rec:
                kind = "dns"
            else:
                kind = "conn"

        if kind not in {"conn", "dns"}:
            errors.append({"line": line_no, "error": f"Unsupported Zeek log kind: {kind}"})
            continue

        try:
            ts_iso = normalize_timestamp(rec.get("ts") or rec.get("timestamp"))
        except ValueError as exc:
            errors.append({"line": line_no, "error": str(exc)})
            continue

        uid = rec.get("uid")
        src_ip = rec.get("id.orig_h") or rec.get("src_ip")
        dst_ip = rec.get("id.resp_h") or rec.get("dst_ip")
        src_port = _safe_int(rec.get("id.orig_p") if rec.get("id.orig_p") is not None else rec.get("src_port"))
        dst_port = _safe_int(rec.get("id.resp_p") if rec.get("id.resp_p") is not None else rec.get("dst_port"))
        proto = rec.get("proto")

        missing_fields: List[str] = []
        for field_name, val in [
            ("uid", uid),
            ("id.orig_h", src_ip),
            ("id.resp_h", dst_ip),
            ("id.orig_p", src_port),
            ("id.resp_p", dst_port),
            ("proto", proto),
        ]:
            if val is None or val == "":
                missing_fields.append(field_name)

        if kind == "dns" and not rec.get("query"):
            missing_fields.append("query")

        if not src_ip and not dst_ip:
            errors.append({"line": line_no, "error": "Zeek record missing both id.orig_h and id.resp_h"})
            continue

        if kind == "dns":
            query = rec.get("query") or "<missing query>"
            rcode = rec.get("rcode_name") or "UNKNOWN"
            raw_label = f"Zeek DNS: {query} ({rcode})"
            summary = [
                f"DNS query '{query}' ({rec.get('qtype_name') or 'A'}) -> {rcode}",
                f"Answers: {rec.get('answers') or 'none'}",
            ]
        else:
            service = rec.get("service") or "unknown"
            conn_state = rec.get("conn_state") or "UNKNOWN"
            raw_label = f"Zeek Conn: {service} [{conn_state}]"
            summary = [
                f"Connection {src_ip}:{src_port or '?'} -> {dst_ip}:{dst_port or '?'} ({proto or '?'})",
                f"Service: {service}, State: {conn_state}, Duration: {rec.get('duration') or 'missing'}s",
            ]

        events.append(
            {
                "timestamp": ts_iso,
                "source": f"zeek_{kind}",
                "stream_mode": stream_mode,
                "scenario_id": scenario_id or rec.get("scenario_id"),
                "capture_id": capture_id or rec.get("capture_id"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": str(proto).upper() if proto else None,
                "flow_id": str(uid) if uid else None,
                "event_type": kind,
                "detector_name": f"zeek_{kind}_context",
                "detector_version": "zeek-readonly-1.0",
                "raw_label": raw_label,
                "category": "CONTEXT",
                "is_attack": False,  # Read-only investigation context
                "confidence": None,
                "severity": "LOW",
                "risk_score": 0,
                "rule_id": None,
                "rule_signature": None,
                "evidence_ref": f"zeek://{kind}/{uid or f'line-{line_no}'}",
                "features": {},
                "missing_fields": missing_fields,
                "explanation": {
                    "method": "zeek_context",
                    "summary": summary,
                    "readonly": True,
                },
                "raw_payload": rec,
                "ground_truth_label": None,
            }
        )

    return {
        "events": events,
        "errors": errors,
        "log_kind": detected_kind,
        "total_lines_parsed": len(records),
    }
