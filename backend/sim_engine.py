# sim_engine.py
import asyncio
import random
from datetime import datetime

# Simulated IPs
IPS = [
    "192.168.1.10", "192.168.1.45", "10.0.0.23",
    "172.16.0.5",   "192.168.2.88", "10.10.10.1",
    "203.0.113.42", "198.51.100.7", "192.0.2.15",
    "172.31.0.99"
]

def get_random_profile(type_name):
    if type_name == "DDoS":
        return {
            "Flow_Duration":         random.uniform(1000, 5000),
            "Total_Fwd_Packets":     random.uniform(5000, 50000),
            "Total_Backward_Packets":random.uniform(1000, 10000),
            "Flow_Bytes/s":          random.uniform(50000, 999999),
            "Flow_Packets/s":        random.uniform(1000, 9999),
            "Fwd_Packet_Length_Max": random.uniform(1400, 1500),
            "Bwd_Packet_Length_Max": random.uniform(1400, 1500),
            "Flow_IAT_Mean":         random.uniform(0, 100),
            "Fwd_IAT_Mean":          random.uniform(0, 80),
            "Active_Mean":           random.uniform(0, 1000),
            "Idle_Mean":             random.uniform(0, 5000),
        }
    elif type_name == "PortScan":
        return {
            "Flow_Duration":         random.uniform(100, 1000),
            "Total_Fwd_Packets":     random.uniform(1, 5),
            "Total_Backward_Packets":random.uniform(0, 3),
            "Flow_Bytes/s":          random.uniform(100, 500),
            "Flow_Packets/s":        random.uniform(10, 200),
            "Fwd_Packet_Length_Max": random.uniform(40, 60),
            "Bwd_Packet_Length_Max": random.uniform(0, 40),
            "Flow_IAT_Mean":         random.uniform(0, 50),
            "Fwd_IAT_Mean":          random.uniform(0, 40),
            "Active_Mean":           random.uniform(0, 500),
            "Idle_Mean":             random.uniform(0, 2000),
        }
    elif type_name == "BruteForce":
        return {
            "Flow_Duration":         random.uniform(10000, 99999),
            "Total_Fwd_Packets":     random.uniform(100, 1000),
            "Total_Backward_Packets":random.uniform(50, 500),
            "Flow_Bytes/s":          random.uniform(1000, 9999),
            "Flow_Packets/s":        random.uniform(10, 100),
            "Fwd_Packet_Length_Max": random.uniform(100, 300),
            "Bwd_Packet_Length_Max": random.uniform(80, 250),
            "Flow_IAT_Mean":         random.uniform(500, 5000),
            "Fwd_IAT_Mean":          random.uniform(400, 4000),
            "Active_Mean":           random.uniform(500, 10000),
            "Idle_Mean":             random.uniform(1000, 20000),
        }
    elif type_name == "Bot":
        return {
            "Flow_Duration":         random.uniform(500, 5000),
            "Total_Fwd_Packets":     random.uniform(50, 500),
            "Total_Backward_Packets":random.uniform(20, 200),
            "Flow_Bytes/s":          random.uniform(500, 5000),
            "Flow_Packets/s":        random.uniform(50, 500),
            "Fwd_Packet_Length_Max": random.uniform(50, 150),
            "Bwd_Packet_Length_Max": random.uniform(50, 150),
            "Flow_IAT_Mean":         random.uniform(100, 1000),
            "Fwd_IAT_Mean":          random.uniform(100, 800),
            "Active_Mean":           random.uniform(100, 2000),
            "Idle_Mean":             random.uniform(500, 5000),
        }
    elif type_name == "WebAttack":
        return {
            "Flow_Duration":         random.uniform(5000, 20000),
            "Total_Fwd_Packets":     random.uniform(20, 100),
            "Total_Backward_Packets":random.uniform(10, 50),
            "Flow_Bytes/s":          random.uniform(200, 2000),
            "Flow_Packets/s":        random.uniform(5, 50),
            "Fwd_Packet_Length_Max": random.uniform(500, 2000),
            "Bwd_Packet_Length_Max": random.uniform(200, 1000),
            "Flow_IAT_Mean":         random.uniform(2000, 8000),
            "Fwd_IAT_Mean":          random.uniform(1500, 6000),
            "Active_Mean":           random.uniform(200, 4000),
            "Idle_Mean":             random.uniform(2000, 10000),
        }
    
    # Default to BENIGN
    return {
        "Flow_Duration":         random.uniform(10000, 500000),
        "Total_Fwd_Packets":     random.uniform(5, 50),
        "Total_Backward_Packets":random.uniform(3, 40),
        "Flow_Bytes/s":          random.uniform(100, 5000),
        "Flow_Packets/s":        random.uniform(1, 50),
        "Fwd_Packet_Length_Max": random.uniform(200, 800),
        "Bwd_Packet_Length_Max": random.uniform(100, 600),
        "Flow_IAT_Mean":         random.uniform(1000, 100000),
        "Fwd_IAT_Mean":          random.uniform(1000, 90000),
        "Active_Mean":           random.uniform(1000, 50000),
        "Idle_Mean":             random.uniform(10000, 500000),
    }

class SimulationEngine:
    def __init__(self):
        self.is_running = False
        self.speed_multiplier = 1.0
        self._task = None
        self.callback = None

    def start(self, callback=None):
        if self.is_running:
            return
        if callback:
            self.callback = callback
        self.is_running = True
        self._task = asyncio.create_task(self._run_loop())

    def stop(self):
        self.is_running = False
        if self._task:
            self._task.cancel()
            self._task = None

    def set_speed(self, multiplier: float):
        self.speed_multiplier = max(0.1, min(10.0, multiplier))

    async def _run_loop(self):
        print("[START] Simulator engine native async loop starting...", flush=True)
        while self.is_running:
            try:
                is_attack = random.random() < 0.3
                attack_type = random.choice(["DDoS", "PortScan", "BruteForce", "Bot", "WebAttack"]) if is_attack else "BENIGN"
                profile = get_random_profile(attack_type)

                flow = {
                    "ip": random.choice(IPS),
                    "Flow_Duration": profile["Flow_Duration"],
                    "Total_Fwd_Packets": profile["Total_Fwd_Packets"],
                    "Total_Backward_Packets": profile["Total_Backward_Packets"],
                    "Flow_Bytes/s": profile["Flow_Bytes/s"],
                    "Flow_Packets/s": profile["Flow_Packets/s"],
                    "Fwd_Packet_Length_Max": profile["Fwd_Packet_Length_Max"],
                    "Bwd_Packet_Length_Max": profile["Bwd_Packet_Length_Max"],
                    "Flow_IAT_Mean": profile["Flow_IAT_Mean"],
                    "Fwd_IAT_Mean": profile["Fwd_IAT_Mean"],
                    "Active_Mean": profile["Active_Mean"],
                    "Idle_Mean": profile["Idle_Mean"],
                }

                if attack_type != "BENIGN":
                    flow["force_attack_label"] = attack_type

                if self.callback:
                    await self.callback(flow)
            except Exception as e:
                print(f"[WARN] Native loop err: {e}")

            actual_delay = 1.0 / self.speed_multiplier
            await asyncio.sleep(actual_delay)

sim_engine = SimulationEngine()
