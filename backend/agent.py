# agent.py
import logging
import os
import ipaddress
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class ThreatEvent:
    ip: str
    risk_score: int
    attack_type: str
    timestamp: str
    confidence: float


class CyberSecurityAgent:
    def __init__(self, db_client=None):
        self.db = db_client
        self.blocked_ips = set()
        self.action_log = []
        self.brute_force_counts = {}
        self.high_sensitivity_ips = set()
        self.block_expirations = {}
        self.block_reasons = {}
        self.block_simulated = {}
        # Detection/simulation is safe by default. Never claims firewall enforcement unless explicitly enabled.
        self.enforcement_enabled = os.getenv("ENFORCEMENT_MODE", "detect-only").lower() == "enabled"

    def elevate_sensitivity(self, ip: str):
        self.high_sensitivity_ips.add(ip)
        logger.info(f"[PROACTIVE] Elevated monitoring sensitivity for {ip}")

    def pre_block_port(self, ip: str, attack_type: str):
        """Advisory proactive port warning (never touches host firewall unless ENFORCEMENT_MODE=enabled)."""
        if not self.enforcement_enabled:
            self.elevate_sensitivity(ip)
            return

        port_map = {
            "BruteForce": ["22", "21", "3389"],
            "WebAttack": ["80", "443", "8080"],
            "Botnet": ["6667", "6697"],
            "DDoS": ["Any"],
        }
        target_ports = port_map.get(attack_type)
        if not target_ports:
            self.elevate_sensitivity(ip)
            return
        if target_ports == ["Any"]:
            self._block_ip(ip)
            return

        import platform
        import subprocess
        if platform.system() == "Windows":
            for port in target_ports:
                try:
                    rule_name = f"CyberShield PreBlock {ip} Port {port}"
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                        capture_output=True, text=True,
                    )
                    subprocess.run(
                        [
                            "netsh", "advfirewall", "firewall", "add", "rule",
                            f"name={rule_name}", "dir=in", "action=block",
                            "protocol=TCP", f"localport={port}", f"remoteip={ip}",
                        ],
                        capture_output=True, text=True,
                    )
                except Exception as fe:
                    logger.error(f"[IPS ERROR] Firewall command failed: {fe}")

    def observe(self, threat: ThreatEvent) -> dict:
        decision = self._decide(threat)
        result = self._act(decision, threat)
        self._log_action(threat, decision, result)
        return result

    def _decide(self, threat: ThreatEvent) -> str:
        if threat.risk_score >= 85 and threat.confidence >= 0.80:
            return "RECOMMEND_BLOCK"
        elif threat.risk_score >= 60 or (threat.ip in self.high_sensitivity_ips and threat.risk_score >= 40):
            return "SEND_ALERT"
        elif threat.risk_score >= 35:
            return "LOG_AND_MONITOR"
        return "ALLOW"

    def _act(self, decision: str, threat: ThreatEvent) -> dict:
        if decision == "RECOMMEND_BLOCK":
            return {"action": "RECOMMEND_BLOCK", "ip": threat.ip, "status": "pending_approval", "is_simulated": True}
        elif decision == "SEND_ALERT":
            return {"action": "SEND_ALERT", "ip": threat.ip, "status": "executed", "is_simulated": True}
        elif decision == "LOG_AND_MONITOR":
            return {"action": "LOG_AND_MONITOR", "ip": threat.ip, "status": "logged", "is_simulated": True}
        return {"action": "ALLOW", "ip": threat.ip, "status": "allowed", "is_simulated": True}

    def _block_ip(
        self,
        ip: str,
        duration_minutes: int = 30,
        reason: str = "Manual/Simulated Quarantine",
        simulate_only: bool = True,
        allow_private_for_demo: bool = False,
    ):
        address = ipaddress.ip_address(ip)
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError("Loopback, multicast, and unspecified addresses cannot be quarantined")
        if not allow_private_for_demo and (address.is_private or address.is_link_local or address.is_reserved):
            raise ValueError("Protected or non-routable addresses cannot be quarantined")

        self.blocked_ips.add(ip)
        self.block_expirations[ip] = datetime.now(timezone.utc) + timedelta(minutes=duration_minutes)
        self.block_reasons[ip] = reason
        is_sim = simulate_only or (not self.enforcement_enabled)
        self.block_simulated[ip] = is_sim

        if is_sim:
            logger.info(f"[SIMULATED IP JAIL] Recorded simulated quarantine for {ip} ({reason})")
            return

        import platform
        import subprocess
        if platform.system() == "Windows":
            try:
                rule_name = f"CyberShield Block {ip}"
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    capture_output=True, text=True,
                )
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}"],
                    capture_output=True, text=True,
                )
            except Exception as fe:
                logger.error(f"[IPS ERROR] Firewall command failed: {fe}")

    def release_ip(self, ip: str):
        self.blocked_ips.discard(ip)
        self.block_expirations.pop(ip, None)
        self.block_reasons.pop(ip, None)
        was_sim = self.block_simulated.pop(ip, True)
        if not was_sim and self.enforcement_enabled:
            import platform
            import subprocess
            if platform.system() == "Windows":
                rule_name = f"CyberShield Block {ip}"
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    capture_output=True,
                )

    def sync_from_db(self, db) -> None:
        """Restore active simulated/approved IP Jail entries from ResponseRecord table after restart."""
        from database import ResponseRecord
        now = datetime.now(timezone.utc)
        records = (
            db.query(ResponseRecord)
            .filter(ResponseRecord.status == "simulated", ResponseRecord.action_type.in_(["quarantine_ip", "isolate_host"]))
            .order_by(ResponseRecord.id.asc())
            .all()
        )
        for rec in records:
            if rec.expires_at:
                try:
                    exp = datetime.fromisoformat(rec.expires_at.replace("Z", "+00:00"))
                    if exp <= now:
                        continue
                except ValueError:
                    exp = now + timedelta(minutes=rec.duration_minutes or 30)
            else:
                exp = now + timedelta(minutes=rec.duration_minutes or 30)
            self.blocked_ips.add(rec.target_ip)
            self.block_expirations[rec.target_ip] = exp
            self.block_reasons[rec.target_ip] = rec.reason or "Simulated quarantine"
            self.block_simulated[rec.target_ip] = rec.is_simulated

    def expire_blocks(self):
        now = datetime.now(timezone.utc)
        for ip, expires_at in list(self.block_expirations.items()):
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                self.blocked_ips.discard(ip)
                self.block_expirations.pop(ip, None)
                self.block_reasons.pop(ip, None)
                self.block_simulated.pop(ip, None)

    def active_blocks(self):
        self.expire_blocks()
        return self.blocked_ips

    def _log_action(self, threat: ThreatEvent, decision: str, result: dict):
        self.action_log.append({
            "timestamp": threat.timestamp,
            "ip": threat.ip,
            "attack_type": threat.attack_type,
            "risk_score": threat.risk_score,
            "decision": decision,
            "result": result,
            "is_simulated": True,
        })
