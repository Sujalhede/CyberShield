# simulator.py
import asyncio
import random
import httpx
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

async def wait_for_backend(client: httpx.AsyncClient):
    """Wait for the backend to load models and report 'ready'."""
    print("[WAIT] Connecting to CyberShield API...", flush=True)
    while True:
        try:
            res = await client.get("http://127.0.0.1:8000/health", timeout=2.0)
            if res.status_code == 200 and res.json().get("status") == "ready":
                print("[OK] Backend Ready: All systems operational.", flush=True)
                return True
            print("[WAIT] Backend Initializing: Models still loading...", flush=True)
        except (httpx.ConnectError, httpx.ReadTimeout):
            print("[WAIT] Backend Offline: Waiting for server to start...", flush=True)
        except Exception as e:
            print(f"[WAIT] Status Check: {type(e).__name__} - {e}", flush=True)
        await asyncio.sleep(5)

async def simulate():
    print("[START] Simulator started - sending traffic to API...", flush=True)
    print("   Press Ctrl+C to stop\n", flush=True)

    # Increase timeout for auth requests to 30s to handle initial load spikes
    timeout = httpx.Timeout(30.0, connect=10.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        # 1. Wait for Backend
        await wait_for_backend(client)

        # 2. Authenticate
        email = "simulator@cybershield.net"
        password = "simulator_pass"
        token = ""
        
        while not token:
            try:
                auth_res = await client.post("http://127.0.0.1:8000/login", data={"username": email, "password": password})
                if auth_res.status_code == 200:
                    token = auth_res.json().get("access_token")
                    print("[OK] Simulator authenticated successfully!", flush=True)
                else:
                    # Auto-provision account if missing
                    print("[INFO] Provisioning simulator account...", flush=True)
                    await client.post("http://127.0.0.1:8000/signup", json={"email": email, "password": password})
                    await asyncio.sleep(2)
            except Exception as e:
                print(f"[WARN] Auth Retry: {type(e).__name__} - {e}", flush=True)
                await asyncio.sleep(3)

        headers = {"Authorization": f"Bearer {token}"}
        # ---------------------------

        count = 0
        while True:
            try:
                # 30% chance of attack, 70% benign
                is_attack = random.random() < 0.3

                if is_attack:
                    attack_type = random.choice(["DDoS", "PortScan", "BruteForce", "Bot", "WebAttack"])
                    profile     = get_random_profile(attack_type)
                else:
                    profile = get_random_profile("BENIGN")

                # Post directly since profile is fully randomized now
                flow = {
                    "ip":                    random.choice(IPS),
                    "Flow_Duration":         profile["Flow_Duration"],
                    "Total_Fwd_Packets":     profile["Total_Fwd_Packets"],
                    "Total_Backward_Packets":profile["Total_Backward_Packets"],
                    "Flow_Bytes/s":          profile["Flow_Bytes/s"],
                    "Flow_Packets/s":        profile["Flow_Packets/s"],
                    "Fwd_Packet_Length_Max": profile["Fwd_Packet_Length_Max"],
                    "Bwd_Packet_Length_Max": profile["Bwd_Packet_Length_Max"],
                    "Flow_IAT_Mean":         profile["Flow_IAT_Mean"],
                    "Fwd_IAT_Mean":          profile["Fwd_IAT_Mean"],
                    "Active_Mean":           profile["Active_Mean"],
                    "Idle_Mean":             profile["Idle_Mean"],
                }

                response = await client.post(
                    "http://127.0.0.1:8000/predict",
                    json=flow,
                    headers=headers
                )
                count += 1
                
                if response.status_code == 403:
                    print(
                        f"[{count:04d}] [BLOCKED] | "
                        f"IP: {flow['ip']:<15} | "
                        f"Status: QUARANTINED (IP Jail Drop) | "
                        f"Action: FIREWALL DROP Subsequent Traffic",
                        flush=True
                    )
                    continue

                result = response.json()
                # Print to terminal
                status = "[ATTACK]" if result.get('is_attack') else "[BENIGN]"
                print(
                    f"[{count:04d}] {status} | "
                    f"IP: {flow['ip']:<15} | "
                    f"Type: {result.get('label','?'):<12} | "
                    f"Risk: {result.get('risk_score', 0):>3}/100",
                    flush=True
                )

            except httpx.ConnectError:
                print("[ERROR] Cannot connect to API. Make sure uvicorn is running on port 8000.")
                await asyncio.sleep(3)

            except Exception as e:
                print(f"[WARN] Error: {e}")

            await asyncio.sleep(0.8)

if __name__ == '__main__':
    try:
        asyncio.run(simulate())
    except KeyboardInterrupt:
        print("\n[STOP] Simulation stopped by user.")
        print("[INFO] Requesting final summary report...")
        try:
            email = "simulator@cybershield.net"
            password = "simulator_pass"
            # Synchronously login to fetch a quick token for teardown actions
            auth_res = httpx.post("http://127.0.0.1:8000/login", data={"username": email, "password": password}, timeout=5.0)
            if auth_res.status_code == 200:
                token = auth_res.json().get("access_token")
                res = httpx.post("http://127.0.0.1:8000/api/send_summary", headers={"Authorization": f"Bearer {token}"}, timeout=10.0)
                if res.status_code == 200:
                    print("[OK] Mission output compiled! Summary report securely delivered to your email address.")
                else:
                    print(f"[FAIL] Failed to trigger report: {res.text}")
            else:
                print("[FAIL] Could not authenticate for final report dispatch.")
        except Exception as e:
            print(f"[ERROR] System error during final dispatch: {e}")
