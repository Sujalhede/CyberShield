# dpi_engine.py
import logging

logger = logging.getLogger(__name__)

# Compile byte-level signatures for massive performance gains
# during tight network loop scanning
SIGNATURES = {
    "SQLi": {
        "patterns": [
            b"DROP TABLE", b"OR 1=1", b"UNION SELECT", b"INSERT INTO", 
            b"SELECT * FROM", b"--", b"xp_cmdshell"
        ],
        "severity": 0.95
    },
    "XSS": {
        "patterns": [
            b"<script>", b"javascript:", b"onerror=", b"onload=", 
            b"alert(", b"document.cookie"
        ],
        "severity": 0.85
    },
    "CMDi": {
        "patterns": [
            b"/bin/bash", b"cmd.exe", b"wget ", b"curl ", 
            b"nc -e", b"chmod 777", b"rm -rf"
        ],
        "severity": 1.0
    },
    "PathTraversal": {
        "patterns": [
            b"../../", b"..\\..\\", b"/etc/passwd", b"/etc/shadow", 
            b"C:\\Windows\\System32"
        ],
        "severity": 0.90
    }
}

def inspect_packet(pkt) -> dict:
    """
    Inspects the raw payload of a Scapy packet for malicious byte sequences,
    and routes specific protocols to specialized HTTP and DNS inspectors.
    Returns a structured dictionary with the results.
    """
    from scapy.all import Raw, TCP, UDP, IP
    from http_inspector import inspect_http
    from dns_inspector import inspect_dns
    
    if pkt.haslayer(IP):
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        
        # Route HTTP traffic
        if pkt.haslayer(TCP) and (pkt[TCP].dport == 80 or pkt[TCP].sport == 80):
            res = inspect_http(pkt, src_ip, dst_ip)
            if res.get("attack_detected"):
                return {
                    "attack_detected": True,
                    "attack_type": res["attack_type"],
                    "matched_pattern": f"{res['suspicious_field']} - {res['details']}",
                    "severity_score": res["confidence_score"]
                }
                
        # Route DNS traffic
        elif pkt.haslayer(UDP) and (pkt[UDP].dport == 53 or pkt[UDP].sport == 53):
            res = inspect_dns(pkt, src_ip)
            if res.get("attack_detected"):
                return {
                    "attack_detected": True,
                    "attack_type": res["attack_type"],
                    "matched_pattern": f"{res['suspicious_field']} - {res['details']}",
                    "severity_score": res["confidence_score"]
                }
    
    # We only care about packets that actually have a data payload
    if not pkt.haslayer(Raw):
        return {
            "attack_detected": False,
            "attack_type": "BENIGN",
            "matched_pattern": None,
            "severity_score": 0.0
        }
        
    payload = pkt[Raw].load
    
    # Fast byte-in-byte scanning
    # Convert payload to lower case to catch variations like "DrOp TaBlE"
    # Note: simple lower() on bytes works for standard ASCII signatures
    payload_lower = payload.lower()
    
    for attack_category, config in SIGNATURES.items():
        for pattern in config["patterns"]:
            # We also lower the pattern just in case
            if pattern.lower() in payload_lower:
                logger.warning(f"[DPI ALERT] Detected {attack_category} signature in packet payload: {pattern.decode('utf-8', errors='ignore')}")
                return {
                    "attack_detected": True,
                    "attack_type": attack_category,
                    "matched_pattern": pattern.decode('utf-8', errors='ignore'),
                    "severity_score": config["severity"]
                }
                
    return {
        "attack_detected": False,
        "attack_type": "BENIGN",
        "matched_pattern": None,
        "severity_score": 0.0
    }
