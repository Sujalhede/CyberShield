# generate_dataset.py
import pandas as pd
import numpy as np

print("Generating synthetic CICIDS-style dataset...")

np.random.seed(42)
n = 50000  # 50,000 rows

# Benign traffic (50%)
benign = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(10000, 500000, int(n*0.5)),
    'Total_Fwd_Packets':      np.random.uniform(5, 50,        int(n*0.5)),
    'Total_Backward_Packets': np.random.uniform(3, 40,        int(n*0.5)),
    'Flow_Bytes/s':           np.random.uniform(100, 5000,    int(n*0.5)),
    'Flow_Packets/s':         np.random.uniform(1, 50,        int(n*0.5)),
    'Fwd_Packet_Length_Max':  np.random.uniform(200, 800,     int(n*0.5)),
    'Bwd_Packet_Length_Max':  np.random.uniform(100, 600,     int(n*0.5)),
    'Flow_IAT_Mean':          np.random.uniform(1000, 100000, int(n*0.5)),
    'Fwd_IAT_Mean':           np.random.uniform(1000, 90000,  int(n*0.5)),
    'Active_Mean':            np.random.uniform(1000, 50000,  int(n*0.5)),
    'Idle_Mean':              np.random.uniform(10000, 500000,int(n*0.5)),
    'Label': 'BENIGN'
})

# DDoS traffic (10%)
ddos = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(1000, 5000,   int(n*0.1)),
    'Total_Fwd_Packets':      np.random.uniform(5000, 50000,  int(n*0.1)),
    'Total_Backward_Packets': np.random.uniform(1000, 10000,  int(n*0.1)),
    'Flow_Bytes/s':           np.random.uniform(50000, 999999,int(n*0.1)),
    'Flow_Packets/s':         np.random.uniform(1000, 9999,   int(n*0.1)),
    'Fwd_Packet_Length_Max':  np.random.uniform(1400, 1500,   int(n*0.1)),
    'Bwd_Packet_Length_Max':  np.random.uniform(1400, 1500,   int(n*0.1)),
    'Flow_IAT_Mean':          np.random.uniform(0, 100,       int(n*0.1)),
    'Fwd_IAT_Mean':           np.random.uniform(0, 80,        int(n*0.1)),
    'Active_Mean':            np.random.uniform(0, 1000,      int(n*0.1)),
    'Idle_Mean':              np.random.uniform(0, 5000,      int(n*0.1)),
    'Label': 'DDoS'
})

# Port Scan (10%)
portscan = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(100, 1000,    int(n*0.1)),
    'Total_Fwd_Packets':      np.random.uniform(1, 5,         int(n*0.1)),
    'Total_Backward_Packets': np.random.uniform(0, 3,         int(n*0.1)),
    'Flow_Bytes/s':           np.random.uniform(100, 500,     int(n*0.1)),
    'Flow_Packets/s':         np.random.uniform(10, 200,      int(n*0.1)),
    'Fwd_Packet_Length_Max':  np.random.uniform(40, 60,       int(n*0.1)),
    'Bwd_Packet_Length_Max':  np.random.uniform(0, 40,        int(n*0.1)),
    'Flow_IAT_Mean':          np.random.uniform(0, 50,        int(n*0.1)),
    'Fwd_IAT_Mean':           np.random.uniform(0, 40,        int(n*0.1)),
    'Active_Mean':            np.random.uniform(0, 500,       int(n*0.1)),
    'Idle_Mean':              np.random.uniform(0, 2000,      int(n*0.1)),
    'Label': 'PortScan'
})

# Brute Force (10%)
brute = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(10000, 99999, int(n*0.1)),
    'Total_Fwd_Packets':      np.random.uniform(100, 1000,    int(n*0.1)),
    'Total_Backward_Packets': np.random.uniform(50, 500,      int(n*0.1)),
    'Flow_Bytes/s':           np.random.uniform(1000, 9999,   int(n*0.1)),
    'Flow_Packets/s':         np.random.uniform(10, 100,      int(n*0.1)),
    'Fwd_Packet_Length_Max':  np.random.uniform(100, 300,     int(n*0.1)),
    'Bwd_Packet_Length_Max':  np.random.uniform(80, 250,      int(n*0.1)),
    'Flow_IAT_Mean':          np.random.uniform(500, 5000,    int(n*0.1)),
    'Fwd_IAT_Mean':           np.random.uniform(400, 4000,    int(n*0.1)),
    'Active_Mean':            np.random.uniform(500, 10000,   int(n*0.1)),
    'Idle_Mean':              np.random.uniform(1000, 20000,  int(n*0.1)),
    'Label': 'BruteForce'
})

# Bot (10%)
bot = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(500, 5000,    int(n*0.1)),
    'Total_Fwd_Packets':      np.random.uniform(50, 500,      int(n*0.1)),
    'Total_Backward_Packets': np.random.uniform(20, 200,      int(n*0.1)),
    'Flow_Bytes/s':           np.random.uniform(500, 5000,    int(n*0.1)),
    'Flow_Packets/s':         np.random.uniform(50, 500,      int(n*0.1)),
    'Fwd_Packet_Length_Max':  np.random.uniform(50, 150,      int(n*0.1)),
    'Bwd_Packet_Length_Max':  np.random.uniform(50, 150,      int(n*0.1)),
    'Flow_IAT_Mean':          np.random.uniform(100, 1000,    int(n*0.1)),
    'Fwd_IAT_Mean':           np.random.uniform(100, 800,     int(n*0.1)),
    'Active_Mean':            np.random.uniform(100, 2000,    int(n*0.1)),
    'Idle_Mean':              np.random.uniform(500, 5000,    int(n*0.1)),
    'Label': 'Bot'
})

# WebAttack (10%)
webattack = pd.DataFrame({
    'Flow_Duration':          np.random.uniform(5000, 20000,  int(n*0.1)),
    'Total_Fwd_Packets':      np.random.uniform(20, 100,      int(n*0.1)),
    'Total_Backward_Packets': np.random.uniform(10, 50,       int(n*0.1)),
    'Flow_Bytes/s':           np.random.uniform(200, 2000,    int(n*0.1)),
    'Flow_Packets/s':         np.random.uniform(5, 50,        int(n*0.1)),
    'Fwd_Packet_Length_Max':  np.random.uniform(500, 2000,    int(n*0.1)),
    'Bwd_Packet_Length_Max':  np.random.uniform(200, 1000,    int(n*0.1)),
    'Flow_IAT_Mean':          np.random.uniform(2000, 8000,   int(n*0.1)),
    'Fwd_IAT_Mean':           np.random.uniform(1500, 6000,   int(n*0.1)),
    'Active_Mean':            np.random.uniform(200, 4000,    int(n*0.1)),
    'Idle_Mean':              np.random.uniform(2000, 10000,  int(n*0.1)),
    'Label': 'WebAttack'
})

# Combine and shuffle
df = pd.concat([benign, ddos, portscan, brute, bot, webattack], ignore_index=True)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

# Save
df.to_csv('data/CICIDS2017.csv', index=False)
print(f"[OK] Dataset created with {len(df)} rows!")
print(f"   Labels: {df['Label'].value_counts().to_dict()}")