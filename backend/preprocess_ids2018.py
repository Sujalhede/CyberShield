import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split

def load_and_preprocess_ids2018(path: str):
    """
    Loads and preprocesses the CSE-CIC-IDS2018 dataset.
    Performs cleaning, label mapping for attack class balancing, feature selection,
    label encoding, feature scaling, and train-test splitting.
    """
    print("Loading dataset...")
    # Using low_memory=False to avoid DtypeWarning for large datasets
    df = pd.read_csv(path, encoding='utf-8', low_memory=False)
    
    # 1. Clean column names (lowercase, strip whitespace, replace spaces with underscores)
    df.columns = df.columns.str.strip().str.lower().str.replace(' ', '_')
    
    # Map 'label' column to lowercase if it's named differently
    if 'label' not in df.columns:
        # Fallback if label is named something else, e.g., 'class'
        potential_labels = [c for c in df.columns if 'label' in c or 'class' in c]
        if potential_labels:
            df.rename(columns={potential_labels[0]: 'label'}, inplace=True)
            
    print("Initial class distribution:")
    print(df['label'].value_counts())
    
    # 2. Handle Missing Values and Infinity
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    
    # 3. Label Mapping (Attack Class Balancing)
    # Target Classes: BENIGN, DDoS, PortScan, Botnet, BruteForce, WebAttack
    
    def map_label(label):
        label_upper = str(label).upper()
        if 'BENIGN' in label_upper or 'NORMAL' in label_upper:
            return 'BENIGN'
        elif 'DDOS' in label_upper or 'DOS' in label_upper:
            return 'DDoS'
        elif 'PORTSCAN' in label_upper or 'NMAP' in label_upper:
            return 'PortScan'
        elif 'BOT' in label_upper:
            return 'Botnet'
        elif 'BRUTEFORCE' in label_upper or 'BRUTE FORCE' in label_upper and 'WEB' not in label_upper and 'XSS' not in label_upper:
            return 'BruteForce'
        elif 'WEB' in label_upper or 'XSS' in label_upper or 'SQL' in label_upper:
            return 'WebAttack'
        else:
            return 'OTHER'
            
    df['mapped_label'] = df['label'].apply(map_label)
    
    # Drop classes that are not part of the required 6
    df = df[df['mapped_label'] != 'OTHER'].copy()
    
    print("\nMapped class distribution:")
    print(df['mapped_label'].value_counts())
    
    # 4. Label Encoding
    le = LabelEncoder()
    df['label_encoded'] = le.fit_transform(df['mapped_label'])
    
    # 5. Feature Selection
    # The actual feature names might differ slightly in IDS2018. 
    # We select common impactful flow features.
    expected_features = [
        'flow_duration', 'tot_fwd_pkts', 'tot_bwd_pkts', 
        'totlen_fwd_pkts', 'totlen_bwd_pkts',
        'flow_byts/s', 'flow_pkts/s', 'fwd_pkt_len_max',
        'bwd_pkt_len_max', 'flow_iat_mean', 'fwd_iat_mean',
        'active_mean', 'idle_mean'
    ]
    
    # Keep only features that exist in the dataframe to prevent KeyError
    feature_cols = [f for f in expected_features if f in df.columns]
    
    if not feature_cols:
        # Fallback to taking numeric columns if expected names don't perfectly match
        print("Warning: Expected feature columns not found. Using numeric columns instead.")
        feature_cols = df.select_dtypes(include=[np.number]).columns.tolist()
        feature_cols = [f for f in feature_cols if f not in ['label_encoded']]
    
    X = df[feature_cols]
    y = df['label_encoded']
    
    # 6. Feature Scaling
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    # 7. Train-Test Splitting (80% Train, 20% Test)
    # Stratified to maintain class ratios
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print("\nPreprocessing complete!")
    print(f"Training set shape: {X_train.shape}")
    print(f"Testing set shape: {X_test.shape}")
    
    return X_train, X_test, y_train, y_test, scaler, le, feature_cols

if __name__ == "__main__":
    # Example usage:
    # X_train, X_test, y_train, y_test, scaler, le, features = load_and_preprocess_ids2018('data/CSE-CIC-IDS2018.csv')
    pass
