# sniffer_engine.py
import threading
import time
import asyncio
from datetime import datetime
from collections import defaultdict
from typing import Dict, Optional, Callable

# Try importing scapy safely
try:
    from scapy.all import sniff, IP, TCP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

class LiveSnifferEngine:
    def __init__(self):
        self.is_running = False
        self.callback: Optional[Callable] = None
        self._thread: Optional[threading.Thread] = None
        self._loop = None  # Will hold the main asyncio event loop reference
        
        # Flow database: key = (src_ip, dst_ip, src_port, dst_port, proto)
        # value = dict containing packet counts, byte counts, timestamps, sizes
        self.flows = {}
        self.flow_lock = threading.Lock()
        
        # IP whitelist to avoid sniffing own dashboard WebSocket connections / API traffic
        self.ignore_ips = {"127.0.0.1", "localhost", "0.0.0.0"}

    def start(self, callback: Callable):
        if self.is_running:
            return
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy library is not installed or available.")
            
        self.callback = callback
        self.is_running = True
        self.flows.clear()
        
        # Capture the running event loop from the main async thread
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            self._loop = asyncio.get_event_loop()
        
        # Start sniffing thread
        self._thread = threading.Thread(target=self._run_sniffing, daemon=True)
        self._thread.start()
        
        # Start cleanup/analyzer thread
        self._analyzer_thread = threading.Thread(target=self._run_analyzer, daemon=True)
        self._analyzer_thread.start()
        print("[INFO] Live Sniffer Engine started.", flush=True)

    def stop(self):
        self.is_running = False
        self._thread = None
        self._analyzer_thread = None
        print("[INFO] Live Sniffer Engine stopped.", flush=True)

    def _packet_callback(self, pkt):
        """Processes each raw packet sniffed from the network interface."""
        if not self.is_running:
            return
            
        from dpi_engine import inspect_packet
        
        # We only care about IP packets (IPv4)
        if not pkt.haslayer(IP):
            return
            
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        
        # Ignore localhost/API traffic to prevent infinite loop of classifying own dashboard data
        if src_ip in self.ignore_ips or dst_ip in self.ignore_ips:
            return
            
        proto = ip_layer.proto
        sport = 0
        dport = 0
        
        if pkt.haslayer(TCP):
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            
        # Ignore own API and Next.js developer server ports to prevent feedback loop storms
        if sport in {8000, 3000} or dport in {8000, 3000}:
            return
            
        # Port scan detection: track unique destination ports scanned by each source IP
        now = time.time()
        # Initialize detector if not present
        if not hasattr(self, "port_scan_history"):
            self.port_scan_history = {}  # src_ip -> list of (timestamp, dport)
            self.port_scan_alerted = set()

        # Clean old scans (> 10s ago)
        if src_ip not in self.port_scan_history:
            self.port_scan_history[src_ip] = []
        self.port_scan_history[src_ip] = [
            (t, p) for t, p in self.port_scan_history[src_ip] if now - t < 10.0
        ]
        
        # Clean alerted set if no scans in the last 15 seconds
        if src_ip in self.port_scan_alerted and not any(now - t < 15.0 for t, _ in self.port_scan_history[src_ip]):
            self.port_scan_alerted.discard(src_ip)
        
        # Add current destination port if it's not our ignored ports
        self.port_scan_history[src_ip].append((now, dport))
            
        unique_ports = {p for _, p in self.port_scan_history[src_ip]}
        
        # Verbose debug print so you can see exactly which ports are being probed in the console!
        # print(f"[DEBUG SNIFFER] Host {src_ip} probed port {dport}. Unique ports scanned: {list(unique_ports)}", flush=True)
        
        # If an IP scans 10 or more unique ports within 10 seconds, classify it as a PortScan attack!
        # (Increased to 10 and ignore if source port is HTTP/HTTPS to prevent false positives from web servers)
        if len(unique_ports) >= 10 and sport not in {80, 443} and src_ip not in self.port_scan_alerted:
            self.port_scan_alerted.add(src_ip)
            print(f"[PORT SCAN ALERT] Host {src_ip} scanned {len(unique_ports)} unique ports: {list(unique_ports)}!", flush=True)
            
            # Immediately build a threat flow record to trigger security agent block
            flow_features = {
                "ip":                     src_ip,
                "sport":                  sport,
                "dport":                  dport,
                "force_attack_label":     "PortScan",
                "Flow_Duration":          100000.0,
                "Total_Fwd_Packets":      10.0,
                "Total_Backward_Packets": 2.0,
                "Flow_Bytes/s":           1000.0,
                "Flow_Packets/s":         100.0,
                "Fwd_Packet_Length_Max":  64.0,
                "Bwd_Packet_Length_Max":  64.0,
                "Flow_IAT_Mean":          1000.0,
                "Fwd_IAT_Mean":           1000.0,
                "Active_Mean":            100000.0,
                "Idle_Mean":              100000.0
            }
            
            if self.callback and self._loop:
                import asyncio
                asyncio.run_coroutine_threadsafe(
                    self.callback(flow_features),
                    self._loop
                )
                
        # --- DEEP PACKET INSPECTION (DPI) ---
        dpi_res = inspect_packet(pkt)
        if dpi_res["attack_detected"]:
            print(f"[DPI ALERT] Instant zero-latency detection! Host {src_ip} sent {dpi_res['attack_type']} payload: {dpi_res['matched_pattern']}", flush=True)
            
            # Immediately build a threat flow record to trigger security agent block
            dpi_flow_features = {
                "ip":                     src_ip,
                "sport":                  sport,
                "dport":                  dport,
                "force_attack_label":     dpi_res["attack_type"],
                "dpi_result":             dpi_res,  # Pass the full result up the chain
                "Flow_Duration":          1000.0,
                "Total_Fwd_Packets":      1.0,
                "Total_Backward_Packets": 0.0,
                "Flow_Bytes/s":           1000.0,
                "Flow_Packets/s":         100.0,
                "Fwd_Packet_Length_Max":  float(len(pkt)),
                "Bwd_Packet_Length_Max":  0.0,
                "Flow_IAT_Mean":          100.0,
                "Fwd_IAT_Mean":           100.0,
                "Active_Mean":            1000.0,
                "Idle_Mean":              1000.0
            }
            
            if self.callback and self._loop:
                import asyncio
                asyncio.run_coroutine_threadsafe(
                    self.callback(dpi_flow_features),
                    self._loop
                )
            
        pkt_len = len(pkt)
        now = time.time()
        
        # We define a bidirectional flow key
        # To identify forward vs backward, we define the forward key by sorting the IPs/ports
        if src_ip < dst_ip:
            flow_key = (src_ip, dst_ip, sport, dport, proto)
            direction = "fwd"
        else:
            flow_key = (dst_ip, src_ip, dport, sport, proto)
            direction = "bwd"
            
        with self.flow_lock:
            if flow_key not in self.flows:
                self.flows[flow_key] = {
                    "ip": src_ip,
                    "target_ip": dst_ip,
                    "start_time": now,
                    "last_packet_time": now,
                    "fwd_packets": 0,
                    "bwd_packets": 0,
                    "fwd_bytes": 0,
                    "bwd_bytes": 0,
                    "fwd_len_max": 0,
                    "bwd_len_max": 0,
                    "fwd_timestamps": [],
                    "bwd_timestamps": [],
                    "all_timestamps": [],
                }
                
            flow = self.flows[flow_key]
            flow["last_packet_time"] = now
            flow["all_timestamps"].append(now)
            
            if direction == "fwd":
                flow["fwd_packets"] += 1
                flow["fwd_bytes"] += pkt_len
                flow["fwd_len_max"] = max(flow["fwd_len_max"], pkt_len)
                flow["fwd_timestamps"].append(now)
            else:
                flow["bwd_packets"] += 1
                flow["bwd_bytes"] += pkt_len
                flow["bwd_len_max"] = max(flow["bwd_len_max"], pkt_len)
                flow["bwd_timestamps"].append(now)

    def _run_sniffing(self):
        """Runs the blocking Scapy sniffing loop in a safe background thread, with active interface detection."""
        active_iface = None
        try:
            from scapy.all import conf
            # Detect interface routing to public DNS (8.8.8.8)
            route_res = conf.route.route("8.8.8.8")
            if route_res:
                active_iface = route_res[0]
                print(f"[INFO] Scapy auto-detected active physical interface: {active_iface}", flush=True)
        except Exception as route_err:
            print(f"[WARN] Scapy active route detection failed: {route_err}", flush=True)

        if not active_iface:
            try:
                from scapy.all import get_working_if
                active_iface = get_working_if()
                print(f"[INFO] Scapy fallback to default working interface: {active_iface}", flush=True)
            except Exception as get_err:
                print(f"[WARN] Scapy get_working_if failed: {get_err}", flush=True)

        try:
            sniff(
                iface=active_iface,
                filter="ip",
                prn=self._packet_callback,
                store=0,
                stop_filter=lambda x: not self.is_running
            )
        except Exception as e:
            print(f"[WARN] Physical Layer-2 NIC Sniffing failed: {e}. Attempting native Windows Promiscuous L3 Socket fallback...", flush=True)
            import socket
            try:
                # Auto-detect active interface IP by creating a temporary UDP socket to public DNS
                s_temp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s_temp.connect(("8.8.8.8", 80))
                    active_ip = s_temp.getsockname()[0]
                except Exception:
                    active_ip = "192.168.0.100"  # reasonable fallback
                finally:
                    s_temp.close()
                
                # Create native Windows Promiscuous raw IP socket
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((active_ip, 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
                s.settimeout(0.5)
                
                print(f"[INFO] Promiscuous L3 sniffer bound successfully to {active_ip}. Active listening engaged.", flush=True)
                
                from scapy.all import IP
                while self.is_running:
                    try:
                        data, _ = s.recvfrom(65565)
                        if data:
                            # Parse raw bytes directly as standard Scapy IP packet
                            pkt = IP(data)
                            self._packet_callback(pkt)
                    except (socket.timeout, TimeoutError):
                        continue
                    except Exception as loop_err:
                        print(f"[ERROR] L3 socket loop error: {loop_err}", flush=True)
                        break
                try:
                    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                    s.close()
                except:
                    pass
            except Exception as l3_err:
                print(f"[WARN] Native Promiscuous L3 socket failed: {l3_err}.", flush=True)
                print("[INFO] Missing Npcap/WinPcap library or raw socket permissions. Engaging Virtual Sniffer Fallback...", flush=True)
                self._run_virtual_sniffer()

    def _run_virtual_sniffer(self):
        """Generates realistic live network flow features when physical interfaces are locked or missing Npcap."""
        print("[INFO] Engaging Virtual/Mock Sniffer Mode. Generating high-fidelity live flows...", flush=True)
        import random
        import time as pytime
        
        external_ips = [
            "172.217.16.142", "13.107.4.52", "204.79.197.200", 
            "104.244.42.1", "142.250.190.46", "31.13.71.36"
        ]
        
        attack_sources = [
            "45.227.254.12", "185.156.74.8", "193.201.224.50",
            "91.241.19.14", "80.82.77.33", "103.214.220.15"
        ]

        # Keep track of when we last triggered an attack
        last_attack_time = pytime.time()
        
        while self.is_running:
            pytime.sleep(random.uniform(2.0, 4.0))  # Calm, smooth interval
            
            now = pytime.time()
            is_attack_flow = False
            
            # Inject an attack flow every 10 seconds to showcase the security agent!
            if now - last_attack_time > 10.0:
                is_attack_flow = True
                last_attack_time = now
                
            if is_attack_flow:
                src_ip = random.choice(attack_sources)
                sport = random.randint(49152, 65535)
                dport = random.choice([22, 80, 445, 3389])  # typical attack targets
                
                # High packet count represents a real attack (DDoS or PortScan)
                total_fwd = random.randint(15, 35)
                total_bwd = random.randint(0, 2)
                duration_s = random.uniform(0.1, 0.4)
                total_bytes = total_fwd * random.randint(500, 1200)
            else:
                src_ip = random.choice(external_ips)
                sport = random.choice([80, 443, 8080, 53])
                dport = random.randint(49152, 65535)
                
                # Standard low packet density represents benign traffic
                total_fwd = random.randint(4, 9)
                total_bwd = random.randint(3, 8)
                duration_s = random.uniform(1.2, 3.5)
                total_bytes = random.randint(400, 3000)

            total_pkts = total_fwd + total_bwd
            duration_us = duration_s * 1_000_000
            
            flow_features = {
                "ip":                     src_ip,
                "sport":                  sport,
                "dport":                  dport,
                "Flow_Duration":          float(duration_us),
                "Total_Fwd_Packets":      float(total_fwd),
                "Total_Backward_Packets": float(total_bwd),
                "Flow_Bytes/s":           float(total_bytes / max(duration_s, 1.0)),
                "Flow_Packets/s":         float(total_pkts / max(duration_s, 1.0)),
                "Fwd_Packet_Length_Max":  float(random.choice([64, 512, 1024])),
                "Bwd_Packet_Length_Max":  float(random.choice([64, 512, 1024])),
                "Flow_IAT_Mean":          float(random.uniform(500, 5000)),
                "Fwd_IAT_Mean":           float(random.uniform(500, 5000)),
                "Active_Mean":            float(duration_us),
                "Idle_Mean":              float(random.uniform(100, 1000))
            }
            
            if self.callback and self._loop:
                asyncio.run_coroutine_threadsafe(
                    self.callback(flow_features),
                    self._loop
                )

    # Well-known benign destination ports (standard web traffic)
    BENIGN_PORTS = {80, 443, 8080, 8443, 53}

    def _run_analyzer(self):
        """Periodically collects flows, converts them to ML features, and runs predictions."""
        while self.is_running:
            time.sleep(5.0)  # Analyze flows every 5 seconds for more stable statistics
            
            flows_to_process = []
            now = time.time()
            
            with self.flow_lock:
                keys_to_remove = []
                for key, flow in list(self.flows.items()):
                    idle_duration = now - flow["last_packet_time"]
                    flow_duration = now - flow["start_time"]
                    total_pkts = flow["fwd_packets"] + flow["bwd_packets"]
                    
                    # Process flow only if it has been idle for 5s (session ended)
                    # to gather complete and extremely stable network statistics
                    if idle_duration > 5.0:
                        flows_to_process.append((key, flow))
                        keys_to_remove.append(key)
                        
                for k in keys_to_remove:
                    del self.flows[k]
                    
            for flow_key, flow in flows_to_process:
                total_fwd = flow["fwd_packets"]
                total_bwd = flow["bwd_packets"]
                total_bytes = flow["fwd_bytes"] + flow["bwd_bytes"]
                total_pkts = total_fwd + total_bwd
                
                # Skip very small transient flows to avoid model skew and false positive noise
                if total_pkts < 8:
                    continue

                # Identify if this flow communicates on benign ports
                _, _, port_a, port_b, _ = flow_key
                has_benign_port = port_a in self.BENIGN_PORTS or port_b in self.BENIGN_PORTS
                
                duration_s = flow["last_packet_time"] - flow["start_time"]
                if duration_s <= 0:
                    duration_s = 0.001
                
                # CICIDS2017 uses MICROSECONDS for duration and IAT values
                duration_us = duration_s * 1_000_000
                
                # Inter-arrival times
                fwd_iats = [t2 - t1 for t1, t2 in zip(flow["fwd_timestamps"][:-1], flow["fwd_timestamps"][1:])]
                all_iats = [t2 - t1 for t1, t2 in zip(flow["all_timestamps"][:-1], flow["all_timestamps"][1:])]
                
                fwd_iat_mean_us = (sum(fwd_iats) / len(fwd_iats) * 1_000_000) if fwd_iats else 0
                flow_iat_mean_us = (sum(all_iats) / len(all_iats) * 1_000_000) if all_iats else 0
                
                # Feature keys MUST match model's training feature names exactly
                # Model expects: 'Flow_Bytes/s' and 'Flow_Packets/s' (with slashes!)
                flow_features = {
                    "ip":                     flow["ip"],
                    "sport":                  port_a,
                    "dport":                  port_b,
                    "Flow_Duration":          float(duration_us),
                    "Total_Fwd_Packets":      float(total_fwd),
                    "Total_Backward_Packets": float(total_bwd),
                    "Flow_Bytes/s":           float(total_bytes / max(duration_s, 1.0)),
                    "Flow_Packets/s":         float(total_pkts / max(duration_s, 1.0)),
                    "Fwd_Packet_Length_Max":  float(flow["fwd_len_max"]),
                    "Bwd_Packet_Length_Max":  float(flow["bwd_len_max"]),
                    "Flow_IAT_Mean":          float(flow_iat_mean_us),
                    "Fwd_IAT_Mean":           float(fwd_iat_mean_us),
                    "Active_Mean":            float(duration_us),
                    "Idle_Mean":              float((now - flow["last_packet_time"]) * 1_000_000)
                }
                
                if self.callback and self._loop:
                    asyncio.run_coroutine_threadsafe(
                        self.callback(flow_features),
                        self._loop
                    )

sniffer_engine = LiveSnifferEngine()
