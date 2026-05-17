import os
import smtplib
from email.message import EmailMessage
from dotenv import load_dotenv

load_dotenv()

# Example: you need to use a gmail app password
EMAIL_SENDER = os.getenv("EMAIL_SENDER")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")

def send_high_risk_alert(to_email: str, ip: str, attack_type: str, risk_score: float, timestamp: str):
    if not EMAIL_SENDER or not EMAIL_PASSWORD:
        print("[WARN] Email credentials not set in .env. Skipping email sending.")
        return False
        
    msg = EmailMessage()
    msg['Subject'] = f"[ALERT] CYBERSHIELD ALERT: High Risk Threat Detected from {ip}"
    msg['From'] = EMAIL_SENDER
    msg['To'] = to_email

    content = f"""
    CyberShield Security Alert
    ==========================
    
    A high-risk threat event has been detected by the AI model.
    
    Details:
    - IP Address: {ip}
    - Attack Type: {attack_type}
    - Risk Score: {risk_score:.2f} / 100
    - Time: {timestamp}
    
    ==========================
    Please review your CyberShield dashboard for more actions.
    """
    msg.set_content(content)

    try:
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
            smtp.login(EMAIL_SENDER, EMAIL_PASSWORD)
            smtp.send_message(msg)
            print(f"[OK] High-risk alert email sent to {to_email}")
            return True
    except Exception as e:
        print(f"[FAIL] Failed to send email: {e}")
        return False

def send_summary_report(to_email: str, stats: dict):
    if not EMAIL_SENDER or not EMAIL_PASSWORD:
        print("[WARN] Email credentials not set in .env. Skipping summary report.")
        return False
        
    msg = EmailMessage()
    msg['Subject'] = "[REPORT] CYBERSHIELD: Mission Complete - Session Summary Report"
    msg['From'] = EMAIL_SENDER
    msg['To'] = to_email

    content = f"""
    CyberShield Security Run Summary
    ================================

    Session Output:
    - Total Traffic Analyzed: {stats.get('total_events', 0)}
    - Total Attacks Detected: {stats.get('total_attacks', 0)}
    - Unique IP Addresses Blocked: {stats.get('blocked_ips', 0)}
    - Maximum Risk Score Encountered: {stats.get('max_risk', 0):.2f} / 100

    Blocked Threat Breakdown:
    """
    
    breakdown = stats.get('threat_breakdown', {})
    if breakdown:
        for threat, count in breakdown.items():
            content += f"    - {threat}: {count}x\n"
    else:
        content += "    - No threats blocked during this session.\n"

    content += """
    ================================
    Stay Secure,
    CyberShield Autonomous Agent
    """
    msg.set_content(content)

    try:
        with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
            smtp.login(EMAIL_SENDER, EMAIL_PASSWORD)
            smtp.send_message(msg)
            print(f"[OK] Protocol complete: Summary report sent to {to_email}")
            return True
    except Exception as e:
        print(f"[FAIL] Failed to send summary: {e}")
        return False
