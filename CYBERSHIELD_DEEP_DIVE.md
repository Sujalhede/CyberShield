# CyberShield: Complete Technical Deep-Dive & Engineering Reference 🛡️

Welcome to your ultimate technical guide. This document explains **exactly how every line of code, mathematical model, and network driver** works in your CyberShield project. Read this thoroughly to fully understand your system and master any question your teacher or examiners ask!

---

## What Problem Does CyberShield Solve?

Modern computer networks are under constant siege from automated botnets, zero-day exploits, and targeted attacks. Traditional firewalls and Intrusion Detection Systems (IDS) rely heavily on static signature matching—if an attack doesn't exactly match a known database of threats, it slips right through. Additionally, when a threat is identified, the response is often reactive, acting only *after* the attack has penetrated the perimeter.

**CyberShield solves three critical problems in modern cybersecurity:**
1. **Zero-Day Threat Detection:** By utilizing AI and Machine Learning (a Stacked Ensemble of models) to analyze the *behavior* of network traffic (packet rates, inter-arrival times, payload structure) rather than just static signatures, it can detect entirely new, unseen attacks.
2. **Proactive Defense via Predictive Forecasting:** It doesn't just react; it learns attack patterns over time (e.g., a Port Scan usually precedes a Brute Force attack). When early reconnaissance is detected, CyberShield proactively blocks the ports likely to be targeted next, stopping the "kill chain" before it fully executes.
3. **Deep Packet Visibility:** Through byte-level DPI and dedicated HTTP/DNS inspectors, it rips open the payload to detect sophisticated application-layer threats like SQL Injections, DNS Tunneling, and Domain Generation Algorithms (DGA) that traditional flow-based machine learning might miss.

---

## 1. Real-Time Packet Sniffing & Flow Reconstruction (Layer 2 & 3)

### How Scapy Sniffs Raw Traffic
In standard networking, your computer's Operating System filters out packets that are not addressed directly to it. 
*   **Promiscuous Mode:** In **Live Sniffer Mode**, CyberShield configures your Network Interface Card (NIC) to run in **promiscuous mode**. This instructs the network card to capture **all raw ethernet frames and IP packets** moving across the physical wire or Wi-Fi channel, regardless of their destination.
*   **Scapy's Role:** Python's `scapy` library hooks into the system's network driver (using Npcap on Windows) to read these raw binary packets.

### From Packets to "Bidirectional Flows"
The Machine Learning model cannot classify individual, isolated packets. It needs **connections (flows)**. 
A flow is defined by a **5-Tuple**:
1.  **Source IP**
2.  **Destination IP**
3.  **Source Port**
4.  **Destination Port**
5.  **Protocol** (TCP, UDP, or ICMP)

```text
[Packet 1: A -> B] ──┐
[Packet 2: B -> A] ──┼──► [Flow Accumulator] ──► Structural Network Flow Features
[Packet 3: A -> B] ──┘
```

#### How the Sniffer Engine reconstructs flows:
1.  As Scapy captures raw packets, the Sniffer Engine reads the headers:
    *   It extracts the IP header (for source/destination IPs) and the TCP/UDP headers (for ports).
2.  It groups packets with the same 5-tuple into a single **Flow Session** in memory.
3.  It tracks metrics like:
    *   **Flow Duration:** The time elapsed between the first and last packet.
    *   **Total Forward Packets:** Number of packets sent from the sender to the receiver.
    *   **Total Backward Packets:** Number of packets returned from the receiver to the sender.
    *   **Inter-Arrival Time (IAT):** The average delay between consecutive packets arriving.

Once a flow finishes or times out, it is compiled into a single dictionary containing **78 structural features** and passed to the machine learning classifier.

---

## 2. The Machine Learning Engine (The "Brain")

### The Algorithm: Stacked Ensemble Machine Learning
Your AI model has evolved from a simple Random Forest into a **Stacked Ensemble Classifier**. 
*   **How it works:** Instead of relying on one algorithm, CyberShield simultaneously feeds network features into multiple powerful models: **XGBoost**, **LightGBM**, and **Random Forest**.
*   **The Meta-Classifier:** Each of these base models evaluates the network flow and outputs its own prediction probabilities. These probabilities are then fed into a final "Meta-Classifier" (a Logistic Regression model) which acts as a master judge, learning which underlying model to trust for specific types of attacks.
*   **Why it's perfect for Cybersecurity:** 
    *   **Maximum Accuracy:** It combines the lightning-fast gradient boosting strengths of XGBoost/LightGBM with the robust decision boundaries of Random Forests, drastically reducing false positives.
    *   **Resistant to Overfitting:** It generalizes incredibly well to new, unseen malware signatures (Zero-Day attacks).

### The Dataset: CSE-CIC-IDS2018
Your model was trained on the **CSE-CIC-IDS2018** dataset, which represents a massive upgrade in scale and complexity over older datasets. It contains real-world captures of benign web activities alongside deep modern attack flows executed on a comprehensive AWS infrastructure, including advanced DDoS, Brute-Force, Botnets, Web Attacks, and Infiltration scenarios.

### Data Preprocessing
Raw network metrics have highly diverse units (e.g., flow duration is measured in millions of microseconds, while packet sizes are in bytes). To feed this safely into the machine learning model, the following crucial steps are run:
1.  **RobustScaler (Feature Scaling):**
    *   Previously a StandardScaler, the system now uses a **RobustScaler** which is highly robust to outliers. It scales features using statistics that ignore outliers, ensuring extreme packet anomalies don't skew the normal distribution.
    *   *Teacher Q:* Why did the console show `UserWarning: X does not have valid feature names`?
    *   *Answer:* The scaler was originally fitted with a pandas DataFrame that had column names, while the live sniffer passes the values as a raw numpy array. It is a harmless warning and does not affect prediction accuracy.
2.  **Feature Selection & Label Encoder:**
    *   A **Feature Selector** limits the input to the top 60 most critical features to increase inference speed and reduce noise.
    *   Machine learning models only understand numbers. The Label Encoder converts text categories (`BENIGN`, `DDoS`, `PortScan`) into numbers (`0`, `1`, `2`) during training, and translates them back to text categories during inference.
3.  **Zero-Day Anomaly Detection:**
    *   Alongside the ensemble, an **Isolation Forest** model runs continuously to detect completely novel attacks by finding anomalous feature patterns that don't match any known traffic baseline.

---

## 3. Deep Packet Inspection (DPI) Engine

While Machine Learning looks at the *metadata* (the envelope) of the traffic, the DPI engine rips open the packet to look at the *payload* (the letter inside).

### Byte-Level Pattern Matching
For ultra-fast, zero-latency detection, CyberShield scans raw packet bytes against known malicious signatures:
*   **SQL Injection (SQLi):** Scans for payloads like `DROP TABLE`, `OR 1=1`, `UNION SELECT`, `xp_cmdshell`.
*   **Cross-Site Scripting (XSS):** Flags tags like `<script>`, `javascript:`, `onerror=`, `onload=`, `document.cookie`.
*   **Command Injection (CMDi):** Looks for `/bin/bash`, `cmd.exe`, `wget `, `curl `, `nc -e`, `rm -rf`.
*   **Path Traversal:** Looks for `../../`, `/etc/passwd`, `C:\Windows\System32`.

### Application-Layer Inspectors (HTTP & DNS)
For more complex protocols, CyberShield routes packets to dedicated inspection modules using Scapy:
*   **HTTP Request Inspector:** Intercepts traffic on Port 80, parsing the HTTP method, path, and User-Agent. It dynamically detects Directory Traversals, known hacking scanners (e.g., `sqlmap`), and executes sliding-window rate limiting to detect HTTP Floods (>100 requests/sec).
*   **DNS Inspection Engine:** Intercepts UDP traffic on Port 53. It guards against DNS-based malware by cross-referencing queries against a known Malicious Domain C2 list, checking for excessively long subdomains (DNS Tunneling), and using advanced consonant-to-vowel ratio heuristics to detect Domain Generation Algorithms (DGA) used by botnets.

---

## 4. Predictive Attack Forecasting

CyberShield features a proprietary **Predictive Forecasting Engine** (`predictor.py`) that analyzes the sequence of attacks over a sliding 5-minute time window. 
*   **Attack Kill Chains:** Hackers rarely launch their final payload immediately. The engine tracks specific evolutionary paths, such as `Recon_to_Exploit` (PortScan -> BruteForce), `Botnet_Deploy` (BruteForce -> Botnet), or a `Full_Kill_Chain` (PortScan -> BruteForce -> Botnet -> DDoS).
*   **Self-Learning Probability Logic:** The predictor continuously learns. If it predicts a BruteForce attack and one occurs, it records a "Hit" and increases its internal probability weight. If it misses, it adjusts the confidence down. Confidence is calculated using a base probability, time decay (recent attacks are weighted higher), and depth bonus (deeper in the chain = more certainty).
*   **Proactive Firewall Defense:** If the system predicts a specific attack is highly likely (e.g., >60% confidence), the **IPS Agent** actively communicates with the host OS (e.g., Windows Advanced Firewall) using `netsh advfirewall` to preemptively drop traffic on predicted target ports (e.g., 22, 21, 3389 for BruteForce) from that IP. For severe predicted threats like DDoS, it preemptively blocks the IP entirely before the attack can even start.

---

## 5. The Intelligent Triage Pipeline & False-Positive Filters

In a real network, there is immense background noise (e.g., Windows updates, NTP requests, DNS queries). If standard ML classifications are run raw, they trigger endless false alarms. Your backend (`main.py`) implements a **high-fidelity multi-stage triage pipeline**:

```text
               [ Flow Dictionary ]
                       │
                       ▼
         ┌───────────────────────────┐
         │ Is it on a Benign Port?   │
         │ (80, 443, 53)             │
         └─────────────┬─────────────┘
                       │
             ┌─────────┴─────────┐
             ▼ Yes               ▼ No
     ┌───────────────┐   ┌───────────────────────────┐
     │ Is PacketRate │   │  Classify using Machine   │
     │   < 300 p/s?  │   │      Learning Model       │
     └───────┬───────┘   └─────────────┬─────────────┘
             │                         │
      ┌──────┴──────┐                  ▼
      ▼ Yes         ▼ No         [ ML Prediction ]
  Force BENIGN   Run ML          Confidence >= 65%?
                                 ┌─────┴─────┐
                                 ▼ Yes       ▼ No
                              Flag Attack  Force BENIGN
```

### The Triage Rules:
1.  **Confidence Thresholding (`ATTACK_CONFIDENCE_THRESHOLD = 0.65`):**
    *   Even if the ML model predicts an attack, if its prediction confidence is less than 65%, the pipeline automatically overrides the prediction to **`BENIGN`**. This filters out uncertain boundary errors.
2.  **Benign Port Bypassing:**
    *   When sniffing traffic on Windows, Scapy captures only *one direction* of your web browsing packets (due to how raw sockets are routed). To the ML model, a flow with 0 backward packets looks exactly like a **PortScan**.
    *   **The Filter:** If a connection runs on ports **80** (HTTP), **443** (HTTPS), or **53** (DNS) and operates at a standard, low packet rate (less than 300 packets/sec), the system immediately forces it to **`BENIGN`**. This ensures your web browsing remains seamless and false-alarm free!

---

## 6. The Intrusion Prevention System (IPS) Agent & "IP Jail"

*   **Intrusion Detection (IDS):** Monitoring and alerting (passive).
*   **Intrusion Prevention (IPS):** Taking active measures to block the attack (active).

CyberShield is a full **IPS** because of the **CyberSecurityAgent (`agent.py`)**:
1.  When an attack is confirmed by the triage pipeline or predicted by the forecaster, a `ThreatEvent` is generated.
2.  The **CyberSecurityAgent** observes this threat and immediately evaluates the risk. If a prediction flags an IP, it can "elevate sensitivity" for closer monitoring or initiate a `pre_block_port` action.
3.  If an attack occurs, it adds the attacker's source IP to the **Blocked IPs Set** (the **`IP Jail`**).
4.  It hooks directly into the host OS's packet filtering engine. On Windows, it automatically executes `netsh advfirewall firewall add rule` to create an active drop block rule, neutralizing the threat at the kernel layer. It also async logs the block event to the database.

---

## 7. Cryptographic Blockchain Logging

Why do we need a blockchain for a cybersecurity system?
*   **The Vulnerability:** When a hacker breaches a server, their very first step is to access `syslog` or administrative log files and delete or modify them to erase any trace of their activity.
*   **The Blockchain Solution:** 
    *   For every attack detected, CyberShield hashes the attack parameters (IP, attack type, risk score, timestamp) into a cryptographic **SHA-256 fingerprint**.
    *   This fingerprint is sent as a transaction and anchored to a local **blockchain network**.
    *   Because block ledgers are decentralized and cryptographically chained together, **the logs are completely immutable**. Even if a hacker gains absolute root privileges on the server, they *cannot* delete or alter the historical logs written to the blockchain!

---

## 8. Explainable AI (XAI) Engine

A major issue with deep AI models is that they are "black boxes"—they say a connection is an attack, but they don't explain *why*. CyberShield integrates an **Explainable AI (XAI)** logic:

```text
[ML Decision: DDoS] ──► [XAI Engine] ──► "Reasoning: Packet rate of 4,500/s indicates flood behavior.
                                           Action: Block source IP & enable rate limiting."
```

*   **How it works:** When the ML model flags a threat, the flow's raw statistics are parsed through rule-based local explanation heuristics in the backend (`xai_engine.py`).
*   **The Output:** It evaluates parameters like high packet rates or high forward packet sizes to explain *why* the model made that decision in plain English (rendered under **AI Threat Intelligence**), giving the security officer immediate clarity on the threat.

---

## 9. The Frontend Command Center (Next.js & WebSockets)

*   **Next.js & React UI:** Builds the single-page application using modern dark-mode layouts, keeping the DOM structure highly responsive.
*   **WebSockets (`ws://localhost:8000/ws/stream`):** Standard HTTP requests use "polling" (asking the server for updates every few seconds). For live cyber threats, this is too slow. WebSockets maintain a **persistent, bidirectional TCP pipe** between the browser and the backend. The millisecond the sniffer captures a packet, the backend pushes it down the WebSocket, making the dashboard update instantly.
*   **Global Threat Map:** Uses a HTML5 Canvas layer overlaid on top of a Leaflet tile map. The canvas uses **Bezier Curves** and custom animation loops (`requestAnimationFrame`) to draw smooth, glowing threat lines arcing across the globe at 60 FPS without dragging down browser performance.
