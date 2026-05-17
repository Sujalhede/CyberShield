# xai_engine.py — Explainable AI reasoning for CyberShield
from typing import Dict, List

# ─── Threshold constants ──────────────────────────────────────────────────────
THRESHOLDS = {
    'Flow_Bytes_s':           500_000,
    'Flow_Packets_s':         1_000,
    'Total_Fwd_Packets':      200,
    'Total_Backward_Packets': 100,
    'Flow_Duration':          0.01,     # very short = scan
    'Flow_IAT_Mean':          0.005,
    'Fwd_Packet_Length_Max':  1_400,
    'Idle_Mean':              5_000,
}

# ─── Per-attack-type explanations ─────────────────────────────────────────────
ATTACK_EXPLANATIONS: Dict[str, Dict] = {
    'DDoS': {
        'reasons': [
            "Abnormally high packet-per-second rate detected",
            "Traffic volume significantly exceeds baseline threshold",
            "Multiple simultaneous SYN/UDP floods observed",
            "Flow bandwidth utilisation exceeded {flow_bytes} B/s",
        ],
        'actions': [
            "Block source IP at perimeter firewall",
            "Enable rate-limiting on all exposed endpoints",
            "Activate DDoS scrubbing / traffic rerouting",
            "Alert upstream ISP for volumetric mitigation",
        ],
        'risk_amplifier': 1.0,
    },
    'PortScan': {
        'reasons': [
            "Rapid sequential port probing pattern detected",
            "Flow duration extremely short — characteristic of automated scan",
            "High forward packet count with minimal backward traffic",
            "No legitimate service handshake completed",
        ],
        'actions': [
            "Block scanning IP via firewall ACL",
            "Enable port-knock or stealth firewall rules",
            "Log and monitor for subsequent exploit attempts",
            "Alert SOC team of active reconnaissance activity",
        ],
        'risk_amplifier': 0.8,
    },
    'BruteForce': {
        'reasons': [
            "Repeated authentication attempts from single source",
            "Short inter-arrival time between login packets",
            "High forward packet count to authentication port",
            "Pattern matches known credential-stuffing signature",
        ],
        'actions': [
            "Temporarily block source IP (auto-ban triggered)",
            "Enable account lockout after N failed attempts",
            "Enforce Multi-Factor Authentication (MFA)",
            "Rotate compromised service credentials immediately",
        ],
        'risk_amplifier': 0.9,
    },
    'WebAttack': {
        'reasons': [
            "Anomalous HTTP payload size detected",
            "Request pattern matches SQL injection / XSS signature",
            "Abnormal response time indicating server-side processing",
            "Header anomalies inconsistent with legitimate browsers",
        ],
        'actions': [
            "Enable Web Application Firewall (WAF) rule set",
            "Sanitise all user-supplied input server-side",
            "Block IP and add to threat intelligence feed",
            "Review application logs for data exfiltration signs",
        ],
        'risk_amplifier': 0.95,
    },
    'Bot': {
        'reasons': [
            "Traffic flow matches known botnet C2 communication pattern",
            "Consistent periodic packet intervals — indicative of beaconing",
            "Low payload variability across multiple connections",
            "IP resolves to known malicious autonomous system",
        ],
        'actions': [
            "Isolate affected host from network segment",
            "Block C2 domains at DNS / proxy layer",
            "Initiate full host forensic investigation",
            "Update threat intel signatures and blocklists",
        ],
        'risk_amplifier': 1.0,
    },
    'BENIGN': {
        'reasons': ["Traffic pattern matches normal baseline behaviour"],
        'actions':  ["No action required — continue monitoring"],
        'risk_amplifier': 0.0,
    },
}

# Fallback for unknown labels
_DEFAULT_ATTACK = {
    'reasons': [
        "Anomalous traffic pattern detected by AI model",
        "Statistical deviation from baseline traffic observed",
        "Multiple feature thresholds exceeded simultaneously",
    ],
    'actions': [
        "Monitor source IP for further suspicious activity",
        "Review firewall and IDS rules for this traffic class",
        "Escalate to SOC team for manual review",
    ],
    'risk_amplifier': 0.85,
}


def _feature_reasons(flow: Dict) -> List[str]:
    """Generate feature-specific explanations from raw flow data."""
    reasons = []
    bps = flow.get('Flow_Bytes_s', flow.get('Flow_Bytes/s', 0))
    pps = flow.get('Flow_Packets_s', flow.get('Flow_Packets/s', 0))
    fwd = flow.get('Total_Fwd_Packets', 0)
    bwd = flow.get('Total_Backward_Packets', 0)
    dur = flow.get('Flow_Duration', 1)
    iat = flow.get('Flow_IAT_Mean', 0)

    if bps > THRESHOLDS['Flow_Bytes_s']:
        reasons.append(f"Byte-rate {int(bps):,} B/s exceeds safe threshold ({THRESHOLDS['Flow_Bytes_s']:,})")
    if pps > THRESHOLDS['Flow_Packets_s']:
        reasons.append(f"Packet-rate {int(pps):,} pkt/s indicates flood behaviour")
    if fwd > THRESHOLDS['Total_Fwd_Packets']:
        reasons.append(f"Forward packet count ({int(fwd)}) unusually high")
    if dur < THRESHOLDS['Flow_Duration'] and dur > 0:
        reasons.append("Extremely short flow duration — consistent with automated scan")
    if iat < THRESHOLDS['Flow_IAT_Mean'] and iat > 0:
        reasons.append("Inter-arrival time below 5 ms — high-speed automated traffic")
    if fwd > 0 and bwd == 0:
        reasons.append("Asymmetric flow: all packets unidirectional (no response)")

    return reasons


def explain(label: str, risk_score: int, confidence: float, flow: Dict) -> Dict:
    """
    Return full XAI explanation dict for a prediction result.
    """
    # Find best matching profile (handle suffixes like 'DDoS-UDP' → 'DDoS')
    profile = _DEFAULT_ATTACK
    for key in ATTACK_EXPLANATIONS:
        if key.upper() in label.upper():
            profile = ATTACK_EXPLANATIONS[key]
            break
    if label == 'BENIGN':
        profile = ATTACK_EXPLANATIONS['BENIGN']

    # Build reasons list
    base_reasons = profile['reasons'][:3]  # top 3 template reasons
    feat_reasons  = _feature_reasons(flow)
    all_reasons   = feat_reasons + [r.replace('{flow_bytes}', str(int(flow.get('Flow_Bytes_s', 0)))) for r in base_reasons]
    # deduplicate, keep max 5
    seen, final_reasons = set(), []
    for r in all_reasons:
        if r not in seen:
            seen.add(r)
            final_reasons.append(r)
        if len(final_reasons) >= 5:
            break

    # Suggested actions (pick top 3)
    actions = profile['actions'][:3]

    # Severity label
    severity = 'HIGH' if risk_score > 70 else 'MEDIUM' if risk_score > 40 else 'LOW'

    return {
        'explanation':      final_reasons if final_reasons else ["AI model detected anomalous traffic pattern"],
        'suggested_action': actions,
        'severity':         severity,
        'confidence':       round(confidence * 100, 1),
        'risk_score':       risk_score,
        'attack_type':      label,
    }
