# xai_engine.py — Explainable AI reasoning & clearly labeled threshold heuristics for CyberShield
from typing import Any, Dict, List, Optional

# ─── Heuristic Threshold Constants (explicitly labeled as rule-of-thumb heuristics) ──
THRESHOLDS = {
    "Flow_Bytes_s": 500_000,
    "Flow_Packets_s": 1_000,
    "Total_Fwd_Packets": 200,
    "Total_Backward_Packets": 100,
    "Flow_Duration": 0.01,  # very short = scan
    "Flow_IAT_Mean": 0.005,
    "Fwd_Packet_Length_Max": 1_400,
    "Idle_Mean": 5_000,
}

ATTACK_EXPLANATIONS: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "reasons": [
            "Abnormally high packet-per-second rate detected (heuristic template)",
            "Traffic volume significantly exceeds baseline threshold",
            "Flow bandwidth utilisation exceeded {flow_bytes} B/s",
        ],
        "actions": [
            "Simulate rate-limiting or perimeter block for source IP",
            "Inspect upstream interface saturation and SYN backlog",
            "Verify target service availability before escalating",
        ],
    },
    "PortScan": {
        "reasons": [
            "Rapid sequential port probing pattern detected",
            "Short flow duration with minimal backward response",
            "Incomplete service handshakes observed",
        ],
        "actions": [
            "Verify whether source IP is an authorized vulnerability scanner",
            "Review host firewall exposure for probed ports",
            "Monitor source IP for follow-on credential or exploit traffic",
        ],
    },
    "BruteForce": {
        "reasons": [
            "Repeated connection/authentication bursts from single source",
            "Short inter-arrival time between login packets",
            "High forward packet volume toward authentication service",
        ],
        "actions": [
            "Check authentication logs on affected host for failed logins",
            "Verify MFA and account lockout policies",
            "Propose simulated IP quarantine if unauthorized",
        ],
    },
    "WebAttack": {
        "reasons": [
            "Anomalous HTTP payload size or parameter structure detected",
            "Request pattern matches injection/traversal indicator",
            "Header or URI anomalies inconsistent with standard requests",
        ],
        "actions": [
            "Inspect web server access logs for matched URI/payload",
            "Confirm WAF/input validation rules on target application",
            "Review response status codes for potential data exposure",
        ],
    },
    "Bot": {
        "reasons": [
            "Flow cadence resembles periodic command-and-control beaconing",
            "Consistent packet size distribution across intervals",
            "Outbound connection behavior deviates from host baseline",
        ],
        "actions": [
            "Check active processes and scheduled tasks on affected host",
            "Inspect DNS query logs for DGA or suspicious C2 domains",
            "Consider simulated host isolation pending endpoint scan",
        ],
    },
    "BENIGN": {
        "reasons": ["Traffic pattern aligns with normal baseline behavior"],
        "actions": ["No containment action required — dismiss if false positive"],
    },
}

_DEFAULT_ATTACK = {
    "reasons": [
        "Anomalous traffic pattern flagged by detector",
        "Statistical deviation from baseline traffic observed",
    ],
    "actions": [
        "Inspect correlated network events and asset context",
        "Record analyst verdict (confirmed / false_positive / uncertain)",
    ],
}


def _heuristic_threshold_reasons(flow: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Generate explicitly labeled threshold-based heuristic explanations from raw flow data."""
    reasons: List[Dict[str, Any]] = []
    bps = float(flow.get("Flow_Bytes_s", flow.get("Flow_Bytes/s", 0)) or 0)
    pps = float(flow.get("Flow_Packets_s", flow.get("Flow_Packets/s", 0)) or 0)
    fwd = float(flow.get("Total_Fwd_Packets", 0) or 0)
    bwd = float(flow.get("Total_Backward_Packets", 0) or 0)
    dur = float(flow.get("Flow_Duration", 1) or 0)
    iat = float(flow.get("Flow_IAT_Mean", 0) or 0)

    if bps > THRESHOLDS["Flow_Bytes_s"]:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Flow_Bytes/s",
            "detail": f"Heuristic: byte-rate {int(bps):,} B/s > threshold {THRESHOLDS['Flow_Bytes_s']:,} B/s",
        })
    if pps > THRESHOLDS["Flow_Packets_s"]:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Flow_Packets/s",
            "detail": f"Heuristic: packet-rate {int(pps):,} pkt/s > threshold {THRESHOLDS['Flow_Packets_s']:,} pkt/s",
        })
    if fwd > THRESHOLDS["Total_Fwd_Packets"]:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Total_Fwd_Packets",
            "detail": f"Heuristic: forward packet count {int(fwd)} > threshold {THRESHOLDS['Total_Fwd_Packets']}",
        })
    if 0 < dur < THRESHOLDS["Flow_Duration"]:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Flow_Duration",
            "detail": f"Heuristic: ultra-short flow duration ({dur:.4f}) < {THRESHOLDS['Flow_Duration']}",
        })
    if 0 < iat < THRESHOLDS["Flow_IAT_Mean"]:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Flow_IAT_Mean",
            "detail": f"Heuristic: mean IAT ({iat:.4f}) < {THRESHOLDS['Flow_IAT_Mean']}",
        })
    if fwd > 0 and bwd == 0:
        reasons.append({
            "method": "heuristic_threshold",
            "feature": "Total_Backward_Packets",
            "detail": "Heuristic: unidirectional flow (Total_Backward_Packets == 0)",
        })

    return reasons


def explain(
    label: str,
    risk_score: int,
    confidence: Optional[float],
    flow: Dict[str, Any],
    feature_attribution: Optional[List[Dict[str, Any]]] = None,
    attribution_method: str = "none",
) -> Dict[str, Any]:
    """
    Return structured explanation separating validated tree feature attribution from
    explicitly labeled heuristic thresholds.
    """
    profile = _DEFAULT_ATTACK
    for key in ATTACK_EXPLANATIONS:
        if key.upper() in label.upper():
            profile = ATTACK_EXPLANATIONS[key]
            break
    if label.upper() == "BENIGN":
        profile = ATTACK_EXPLANATIONS["BENIGN"]

    heuristics = _heuristic_threshold_reasons(flow)
    bps_val = int(float(flow.get("Flow_Bytes_s", flow.get("Flow_Bytes/s", 0)) or 0))
    template_reasons = [r.replace("{flow_bytes}", str(bps_val)) for r in profile["reasons"][:3]]

    flat_reasons: List[str] = []
    if feature_attribution:
        for item in feature_attribution[:3]:
            sign = "+" if item["contribution"] >= 0 else ""
            flat_reasons.append(
                f"Model attribution ({attribution_method}): {item['feature']} ({sign}{item['contribution']:.4f})"
            )
    for h in heuristics[:3]:
        flat_reasons.append(h["detail"])
    for tr in template_reasons:
        if tr not in flat_reasons:
            flat_reasons.append(tr)
        if len(flat_reasons) >= 5:
            break

    severity = "HIGH" if risk_score >= 75 else "MEDIUM" if risk_score >= 45 else "LOW"

    return {
        "explanation": flat_reasons or ["Detector flagged anomalous flow"],
        "heuristic_checks": heuristics,
        "heuristic_label": "Thresholds above are static domain heuristics, separate from ML model feature attribution.",
        "feature_attribution": feature_attribution or [],
        "attribution_method": attribution_method,
        "suggested_action": profile["actions"][:3],
        "severity": severity,
        "confidence": round(confidence * 100, 1) if confidence is not None else None,
        "risk_score": risk_score,
        "attack_type": label,
    }
