# agent.py
import logging
from datetime import datetime
from dataclasses import dataclass

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@dataclass
class ThreatEvent:
    ip:          str
    risk_score:  int
    attack_type: str
    timestamp:   str
    confidence:  float

class CyberSecurityAgent:
    def __init__(self, db_client=None):
        self.db           = db_client
        self.blocked_ips  = set()
        self.action_log   = []
        self.brute_force_counts = {}

    def observe(self, threat: ThreatEvent) -> dict:
        decision = self._decide(threat)
        result   = self._act(decision, threat)
        self._log_action(threat, decision, result)
        return result

    def _decide(self, threat: ThreatEvent) -> str:
        if threat.attack_type == "DDoS" or threat.risk_score >= 80:
            return 'BLOCK_IP'
        elif threat.attack_type == "BruteForce":
            self.brute_force_counts[threat.ip] = self.brute_force_counts.get(threat.ip, 0) + 1
            if self.brute_force_counts[threat.ip] >= 3:
                return 'SEND_ALERT'
            else:
                return 'LOG_AND_MONITOR'
        elif threat.risk_score >= 60:
            return 'SEND_ALERT'
        elif threat.risk_score >= 35:
            return 'LOG_AND_MONITOR'
        else:
            return 'ALLOW'

    def _act(self, decision: str, threat: ThreatEvent) -> dict:
        if decision == 'BLOCK_IP':
            self._block_ip(threat.ip)
            return {'action': 'BLOCK_IP',        'ip': threat.ip, 'status': 'executed'}

        elif decision == 'SEND_ALERT':
            logger.warning(f"[ALERT] Internal UI Alert triggered for {threat.ip} ({threat.attack_type})")
            return {'action': 'SEND_ALERT',       'ip': threat.ip, 'status': 'executed'}

        elif decision == 'LOG_AND_MONITOR':
            logger.info(f"Monitoring {threat.ip} | Risk: {threat.risk_score}")
            return {'action': 'LOG_AND_MONITOR',  'ip': threat.ip, 'status': 'logged'}

        return     {'action': 'ALLOW',            'ip': threat.ip, 'status': 'allowed'}

    def _block_ip(self, ip: str):
        self.blocked_ips.add(ip)
        logger.info(f"[BLOCK] Blocked IP: {ip}")
        if self.db:
            import asyncio
            asyncio.create_task(
                self.db.blocked_ips.insert_one({
                    'ip': ip,
                    'blocked_at': datetime.utcnow().isoformat()
                })
            )

    def _log_action(self, threat: ThreatEvent, decision: str, result: dict):
        self.action_log.append({
            'timestamp':   threat.timestamp,
            'ip':          threat.ip,
            'attack_type': threat.attack_type,
            'risk_score':  threat.risk_score,
            'decision':    decision,
            'result':      result
        })