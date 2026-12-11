import time
import re
from collections import defaultdict

# Simple sliding window rate limit tracking
# Dictionary of IP -> list of timestamps
http_request_history = defaultdict(list)
HTTP_FLOOD_THRESHOLD = 100 # requests per second
HTTP_FLOOD_WINDOW = 1.0 # second

SUSPICIOUS_PATHS = [
    b"/admin", b"/phpmyadmin", b"/wp-login.php", 
    b"/etc/passwd", b"/.env", b"/config", b"/backup"
]

MALICIOUS_USER_AGENTS = [
    b"sqlmap", b"nikto", b"nmap", b"masscan", b"zgrab"
]

def inspect_http(pkt, src_ip, dst_ip):
    """
    Analyzes raw TCP payload for HTTP attacks.
    Returns: {"attack_detected": bool, "attack_type": str, "suspicious_field": str, "confidence_score": float, "details": str}
    """
    result = {
        "attack_detected": False,
        "attack_type": "",
        "suspicious_field": "",
        "confidence_score": 0.0,
        "details": ""
    }
    
    if not pkt.haslayer("Raw"):
        return result
        
    payload = bytes(pkt["Raw"])
    
    # Very basic HTTP check
    if not (payload.startswith(b"GET ") or payload.startswith(b"POST ") or payload.startswith(b"PUT ") or payload.startswith(b"DELETE ")):
        return result
        
    # --- HTTP Flood Check ---
    now = time.time()
    http_request_history[src_ip] = [t for t in http_request_history[src_ip] if now - t < HTTP_FLOOD_WINDOW]
    http_request_history[src_ip].append(now)
    
    if len(http_request_history[src_ip]) > HTTP_FLOOD_THRESHOLD:
        result["attack_detected"] = True
        result["attack_type"] = "HTTP_Flood"
        result["suspicious_field"] = f"Requests/sec: {len(http_request_history[src_ip])}"
        result["confidence_score"] = 0.99
        result["details"] = "Exceeded 100 HTTP requests per second"
        return result
        
    # Extract HTTP headers and path
    lines = payload.split(b"\r\n")
    if not lines:
        return result
        
    request_line = lines[0]
    parts = request_line.split(b" ")
    if len(parts) >= 2:
        method = parts[0]
        path = parts[1]
        
        # Check suspicious paths
        for p in SUSPICIOUS_PATHS:
            if p in path:
                result["attack_detected"] = True
                result["attack_type"] = "WebAttack-SuspiciousPath"
                result["suspicious_field"] = path.decode('utf-8', errors='ignore')
                result["confidence_score"] = 0.95
                result["details"] = f"Requested restricted/sensitive path: {p.decode()}"
                return result
                
        # Check Directory Traversal
        if b"../" in path or b"%2e%2e" in path.lower() or b"%252e" in path.lower():
            result["attack_detected"] = True
            result["attack_type"] = "WebAttack-DirTraversal"
            result["suspicious_field"] = path.decode('utf-8', errors='ignore')
            result["confidence_score"] = 0.98
            result["details"] = "Directory traversal pattern detected in URL path"
            return result

    # Check Headers
    user_agent = b""
    for line in lines[1:]:
        if line.lower().startswith(b"user-agent:"):
            user_agent = line.lower()
            break
            
    if user_agent:
        for ua in MALICIOUS_USER_AGENTS:
            if ua in user_agent:
                result["attack_detected"] = True
                result["attack_type"] = "WebAttack-Scanner"
                result["suspicious_field"] = user_agent.decode('utf-8', errors='ignore')
                result["confidence_score"] = 0.95
                result["details"] = f"Malicious automated scanner detected: {ua.decode()}"
                return result

    return result
