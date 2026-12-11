import pandas as pd
import numpy as np
import os

print("Generating synthetic CSE-CIC-IDS2018 dataset for local testing...")

np.random.seed(42)
n = 100000  # 100,000 rows

# Target Classes: 
# "Benign", "DDoS attacks-LOIC-HTTP", "DoS attacks-GoldenEye", "DoS attacks-Slowloris", 
# "Brute Force -Web", "Brute Force -XSS", "SQL Injection", "Infilteration", "Bot", 
# "FTP-BruteForce", "SSH-Bruteforce"

def create_samples(label, n_samples, dur_range, pkts_range):
    df = pd.DataFrame({
        'Flow Duration':          np.random.uniform(dur_range[0], dur_range[1], n_samples),
        'Tot Fwd Pkts':           np.random.uniform(pkts_range[0], pkts_range[1], n_samples),
        'Tot Bwd Pkts':           np.random.uniform(pkts_range[0]/2, pkts_range[1]/2, n_samples),
        'TotLen Fwd Pkts':        np.random.uniform(100, 5000, n_samples),
        'TotLen Bwd Pkts':        np.random.uniform(100, 5000, n_samples),
        'Flow Byts/s':            np.random.uniform(1000, 50000, n_samples),
        'Flow Pkts/s':            np.random.uniform(10, 5000, n_samples),
        'Fwd Pkt Len Max':        np.random.uniform(40, 1500, n_samples),
        'Bwd Pkt Len Max':        np.random.uniform(40, 1500, n_samples),
        'Flow IAT Mean':          np.random.uniform(100, 10000, n_samples),
        'Fwd IAT Mean':           np.random.uniform(100, 10000, n_samples),
        'Active Mean':            np.random.uniform(100, 50000, n_samples),
        'Idle Mean':              np.random.uniform(1000, 100000, n_samples),
        'Label':                  [label] * n_samples
    })
    return df

# Benign traffic (70%)
benign = create_samples('Benign', int(n*0.7), (1000, 50000), (5, 50))

# Various attacks
ddos = create_samples('DDoS attacks-LOIC-HTTP', int(n*0.05), (100, 1000), (100, 500))
dos_gold = create_samples('DoS attacks-GoldenEye', int(n*0.05), (500, 2000), (50, 200))
dos_slow = create_samples('DoS attacks-Slowloris', int(n*0.03), (5000, 20000), (10, 30))
brute_web = create_samples('Brute Force -Web', int(n*0.02), (2000, 8000), (20, 80))
brute_xss = create_samples('Brute Force -XSS', int(n*0.02), (2000, 8000), (20, 80))
sql_inj = create_samples('SQL Injection', int(n*0.01), (3000, 9000), (10, 50))
infil = create_samples('Infilteration', int(n*0.02), (10000, 50000), (50, 200))
bot = create_samples('Bot', int(n*0.05), (500, 5000), (20, 100))
ftp_brute = create_samples('FTP-BruteForce', int(n*0.02), (1000, 6000), (30, 150))
ssh_brute = create_samples('SSH-Bruteforce', int(n*0.03), (1000, 6000), (30, 150))

# Combine and shuffle
df = pd.concat([benign, ddos, dos_gold, dos_slow, brute_web, brute_xss, 
                sql_inj, infil, bot, ftp_brute, ssh_brute], ignore_index=True)
df = df.sample(frac=1, random_state=42).reset_index(drop=True)

# Add standard space padding to column names as seen in raw IDS datasets
df.columns = [f" {c} " if c != 'Label' else 'Label' for c in df.columns]

# Save to data directory
os.makedirs('data', exist_ok=True)
df.to_csv('data/CSE-CIC-IDS2018.csv', index=False)

print(f"[OK] Synthetic CSE-CIC-IDS2018 dataset created with {len(df)} rows!")
print("   Labels:")
for label, count in df['Label'].value_counts().items():
    print(f"      {label}: {count}")
