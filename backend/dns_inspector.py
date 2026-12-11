import time
import math
from collections import defaultdict

# DNS Query Tracking for Rapid Polling
dns_query_history = defaultdict(list)
RAPID_DNS_THRESHOLD = 50 # queries
RAPID_DNS_WINDOW = 60.0 # seconds

# Realistic malicious domains list (malware C2 servers, phishing drops)
MALICIOUS_DOMAINS = {
    b"evil-c2-server.net", b"phishing-login-update.com", b"malware-payload-drop.org",
    b"fake-bank-secure.com", b"hacker-command-center.io", b"cryptolocker-pay.net",
    b"botnet-controller.xyz", b"stolen-data-drop.ru", b"exploit-kit-landing.info",
    b"trojan-downloader.biz", b"ransomware-key-server.com", b"apt-group-c2.net"
}
# (Note: For this project we just populate a few dozen realistically named ones 
# but imagine a list of 100+ here).
for i in range(13, 101):
    MALICIOUS_DOMAINS.add(f"malicious-domain-{i}.com".encode())

def count_vowels_consonants(domain_str):
    vowels = "aeiouAEIOU"
    v_count = 0
    c_count = 0
    for char in domain_str:
        if char.isalpha():
            if char in vowels:
                v_count += 1
            else:
                c_count += 1
    return v_count, c_count

def inspect_dns(pkt, src_ip):
    """
    Analyzes raw DNS packets.
    Returns: {"attack_detected": bool, "attack_type": str, "suspicious_field": str, "confidence_score": float, "details": str}
    """
    result = {
        "attack_detected": False,
        "attack_type": "",
        "suspicious_field": "",
        "confidence_score": 0.0,
        "details": ""
    }
    
    # Check if Scapy parsed it as DNS
    if not pkt.haslayer("DNS") or not pkt.haslayer("DNSQR"):
        return result
        
    dns_layer = pkt["DNS"]
    
    # We only inspect queries
    if dns_layer.qr != 0: 
        return result
        
    query_record = pkt["DNSQR"]
    if not hasattr(query_record, 'qname') or not query_record.qname:
        return result
        
    qname = query_record.qname.rstrip(b'.')
    
    # --- 1. Malicious Domain Check ---
    if qname in MALICIOUS_DOMAINS or any(m in qname for m in MALICIOUS_DOMAINS):
        result["attack_detected"] = True
        result["attack_type"] = "DNS_Malicious_Domain"
        result["suspicious_field"] = qname.decode('utf-8', errors='ignore')
        result["confidence_score"] = 0.99
        result["details"] = "Queried known malicious C2 or malware domain."
        return result

    # --- 2. DNS Tunneling Detection (Long Subdomains) ---
    parts = qname.split(b'.')
    if len(parts) > 2:
        # Check the length of the subdomain (everything before the domain.tld)
        subdomain = b".".join(parts[:-2])
        if len(subdomain) > 50:
            result["attack_detected"] = True
            result["attack_type"] = "DNS_Tunneling"
            result["suspicious_field"] = qname.decode('utf-8', errors='ignore')
            result["confidence_score"] = 0.90
            result["details"] = f"Suspiciously long subdomain detected ({len(subdomain)} chars). Possible data exfiltration."
            return result

    # --- 3. DGA (Domain Generation Algorithm) Detection ---
    domain_str = qname.decode('utf-8', errors='ignore')
    v_count, c_count = count_vowels_consonants(domain_str)
    
    # If the domain is mostly consonants (e.g. jksdfhgksjdf.com)
    if c_count > 0 and v_count > 0:
        ratio = c_count / v_count
        if ratio > 5.0 and len(domain_str) > 12: # Thresholds: heavily skewed and somewhat long
            result["attack_detected"] = True
            result["attack_type"] = "DNS_DGA"
            result["suspicious_field"] = domain_str
            result["confidence_score"] = 0.85
            result["details"] = f"High consonant-to-vowel ratio ({ratio:.1f}). Possible DGA domain."
            return result
    elif c_count > 10 and v_count == 0:
        result["attack_detected"] = True
        result["attack_type"] = "DNS_DGA"
        result["suspicious_field"] = domain_str
        result["confidence_score"] = 0.95
        result["details"] = "No vowels in a long domain. Highly likely DGA."
        return result

    # --- 4. Rapid DNS Query Detection ---
    now = time.time()
    dns_query_history[src_ip] = [(t, q) for t, q in dns_query_history[src_ip] if now - t < RAPID_DNS_WINDOW]
    dns_query_history[src_ip].append((now, qname))
    
    unique_domains = {q for t, q in dns_query_history[src_ip]}
    
    if len(unique_domains) > RAPID_DNS_THRESHOLD:
        result["attack_detected"] = True
        result["attack_type"] = "DNS_Rapid_Scan"
        result["suspicious_field"] = f"Unique Domains/min: {len(unique_domains)}"
        result["confidence_score"] = 0.88
        result["details"] = f"Automated scanning detected: {len(unique_domains)} unique domains queried in 1 minute."
        # Reset the history to avoid flooding alerts for this IP immediately
        dns_query_history[src_ip] = [] 
        return result

    return result
