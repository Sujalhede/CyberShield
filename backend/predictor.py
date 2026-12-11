import json
import os
import time
from datetime import datetime

class AttackPredictor:
    def __init__(self, weights_file='prediction_weights.json'):
        self.weights_file = weights_file
        self.sliding_window_minutes = 5
        self.ip_history = {}  # {ip: [(timestamp, attack_type), ...]}
        
        # Load weights if exist, else use defaults
        self.chains = self._load_weights()

    def _load_weights(self):
        default_chains = {
            "Recon_to_Exploit": {
                "chain": ["PortScan", "BruteForce"],
                "probability": 0.78,
                "hits": 0, "misses": 0
            },
            "Recon_to_Web": {
                "chain": ["PortScan", "WebAttack"],
                "probability": 0.45,
                "hits": 0, "misses": 0
            },
            "Botnet_Deploy": {
                "chain": ["BruteForce", "Botnet"],
                "probability": 0.65,
                "hits": 0, "misses": 0
            },
            "Botnet_to_DDoS": {
                "chain": ["Botnet", "DDoS"],
                "probability": 0.82,
                "hits": 0, "misses": 0
            },
            "Full_Kill_Chain": {
                "chain": ["PortScan", "BruteForce", "Botnet", "DDoS"],
                "probability": 0.71,
                "hits": 0, "misses": 0
            },
            "Web_to_Brute": {
                "chain": ["WebAttack", "BruteForce"],
                "probability": 0.58,
                "hits": 0, "misses": 0
            },
            "Web_to_DDoS": {
                "chain": ["WebAttack", "DDoS"],
                "probability": 0.43,
                "hits": 0, "misses": 0
            }
        }
        if os.path.exists(self.weights_file):
            try:
                with open(self.weights_file, 'r') as f:
                    return json.load(f)
            except Exception as e:
                print(f"[WARN] Could not load {self.weights_file}: {e}")
        return default_chains

    def _save_weights(self):
        try:
            with open(self.weights_file, 'w') as f:
                json.dump(self.chains, f, indent=4)
        except Exception as e:
            print(f"[WARN] Could not save {self.weights_file}: {e}")

    def _cleanup_old_history(self, current_time):
        cutoff = current_time - (self.sliding_window_minutes * 60)
        for ip in list(self.ip_history.keys()):
            # Filter history keeping only events within the window
            self.ip_history[ip] = [event for event in self.ip_history[ip] if event[0] >= cutoff]
            if not self.ip_history[ip]:
                del self.ip_history[ip]

    def _normalize_attack_type(self, attack_type):
        """Standardizes dataset attack classes to the generic chain names."""
        attack_type = attack_type.lower()
        if "portscan" in attack_type: return "PortScan"
        if "brute force" in attack_type or "bruteforce" in attack_type: return "BruteForce"
        if "bot" in attack_type: return "Botnet"
        if "ddos" in attack_type or "dos" in attack_type: return "DDoS"
        if "web" in attack_type or "sql" in attack_type or "xss" in attack_type: return "WebAttack"
        return "Unknown"

    def record_attack(self, ip, raw_attack_type):
        """Records an attack and checks if it fulfills a previous prediction."""
        if raw_attack_type == "BENIGN":
            return None

        current_time = time.time()
        self._cleanup_old_history(current_time)
        
        attack_type = self._normalize_attack_type(raw_attack_type)
        if attack_type == "Unknown":
            return None

        if ip not in self.ip_history:
            self.ip_history[ip] = []
            
        # Check if this attack fulfills a prediction (Self-Learning)
        # Simple heuristic: Look at the last attack, what did we predict?
        if len(self.ip_history[ip]) > 0:
            last_attack = self.ip_history[ip][-1][1]
            self._update_learning(last_attack, attack_type)

        self.ip_history[ip].append((current_time, attack_type))
        return self.predict_next_attack(ip, current_time)

    def _update_learning(self, previous_attack, current_attack):
        """Adjusts probabilities based on whether the expected sequence occurred."""
        updated = False
        for chain_name, data in self.chains.items():
            chain_seq = data["chain"]
            # Look for a 2-step transition that matches
            for i in range(len(chain_seq) - 1):
                if chain_seq[i] == previous_attack:
                    if chain_seq[i+1] == current_attack:
                        # HIT!
                        data["hits"] += 1
                        data["probability"] = min(0.99, data["probability"] + 0.02)
                        updated = True
                        print(f"[FORECAST] HIT: {chain_name} chain progressed. Weight increased.")
                    else:
                        # MISS! (This chain predicted something else)
                        # We don't penalize too heavily, as multiple chains can start from the same state
                        data["misses"] += 1
                        data["probability"] = max(0.10, data["probability"] - 0.01)
                        updated = True
        if updated:
            self._save_weights()

    def predict_next_attack(self, ip, current_time):
        history = self.ip_history.get(ip, [])
        if not history:
            return None
            
        # Extract just the sequence of attack types
        seq = [event[1] for event in history]
        last_attack_time = history[-1][0]
        time_since_last = current_time - last_attack_time
        
        best_prediction = None
        highest_confidence = 0
        best_chain_name = ""

        for chain_name, data in self.chains.items():
            chain_seq = data["chain"]
            base_prob = data["probability"]
            
            # Find the longest matching suffix of history that is a prefix of the chain
            # e.g., if history is [A, B] and chain is [A, B, C, D], match is length 2
            match_len = 0
            for i in range(1, min(len(seq), len(chain_seq) - 1) + 1):
                if seq[-i:] == chain_seq[:i]:
                    match_len = i
            
            # Or simpler: just check where the *last* attack is in the chain
            # and predict the next one.
            last_attack = seq[-1]
            if last_attack in chain_seq[:-1]: # It's in the chain and has a successor
                idx = chain_seq.index(last_attack)
                next_expected = chain_seq[idx + 1]
                
                # Calculate confidence
                # 1. Base probability of the chain
                # 2. Time decay (more recent = higher confidence)
                time_decay = max(0.5, 1.0 - (time_since_last / (self.sliding_window_minutes * 60)))
                
                # 3. Depth bonus (deeper into the chain = more certain)
                depth_bonus = 1.0 + (idx * 0.1) 
                
                confidence = base_prob * time_decay * depth_bonus
                
                # Cap at 99%
                confidence = min(0.99, confidence)
                
                if confidence > highest_confidence and confidence > 0.60:
                    highest_confidence = confidence
                    best_prediction = next_expected
                    best_chain_name = chain_name

        if best_prediction:
            hits = self.chains[best_chain_name]["hits"]
            misses = self.chains[best_chain_name]["misses"]
            total = hits + misses
            accuracy = f"{(hits / total * 100):.1f}%" if total > 0 else "N/A"
            
            return {
                "predicted_attack": best_prediction,
                "probability": int(highest_confidence * 100),
                "urgency_seconds": 120, # Static estimate for now
                "pre_block_activated": True,
                "historical_accuracy": accuracy,
                "chain_name": best_chain_name
            }
        
        return None
