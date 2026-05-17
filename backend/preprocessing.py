# preprocessing.py
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split

def load_and_preprocess(path: str):
    df = pd.read_csv(path, encoding='cp1252')
    df.columns = df.columns.str.strip().str.replace(' ', '_')
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)

    le = LabelEncoder()
    df['Label_encoded'] = le.fit_transform(df['Label'])

    feature_cols = [
        'Flow_Duration', 'Total_Fwd_Packets', 'Total_Backward_Packets',
        'Flow_Bytes/s', 'Flow_Packets/s', 'Fwd_Packet_Length_Max',
        'Bwd_Packet_Length_Max', 'Flow_IAT_Mean', 'Fwd_IAT_Mean',
        'Active_Mean', 'Idle_Mean'
    ]

    # Keep only columns that exist in the dataset
    feature_cols = [f for f in feature_cols if f in df.columns]

    X = df[feature_cols]
    y = df['Label_encoded']

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.2, random_state=42, stratify=y
    )

    return X_train, X_test, y_train, y_test, scaler, le, feature_cols