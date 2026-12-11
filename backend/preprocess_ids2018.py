import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, RobustScaler
from sklearn.model_selection import GroupShuffleSplit


CANONICAL_FEATURE_ALIASES = {
    "Flow_Duration": ["flow_duration", "Flow Duration", "Flow_Duration"],
    "Total_Fwd_Packets": ["tot_fwd_pkts", "Tot Fwd Pkts", "Total_Fwd_Packets"],
    "Total_Backward_Packets": ["tot_bwd_pkts", "Tot Bwd Pkts", "Total_Backward_Packets"],
    "Flow_Bytes/s": ["flow_byts/s", "Flow Byts/s", "Flow_Bytes/s"],
    "Flow_Packets/s": ["flow_pkts/s", "Flow Pkts/s", "Flow_Packets/s"],
    "Fwd_Packet_Length_Max": ["fwd_pkt_len_max", "Fwd Pkt Len Max", "Fwd_Packet_Length_Max"],
    "Bwd_Packet_Length_Max": ["bwd_pkt_len_max", "Bwd Pkt Len Max", "Bwd_Packet_Length_Max"],
    "Flow_IAT_Mean": ["flow_iat_mean", "Flow IAT Mean", "Flow_IAT_Mean"],
    "Fwd_IAT_Mean": ["fwd_iat_mean", "Fwd IAT Mean", "Fwd_IAT_Mean"],
    "Active_Mean": ["active_mean", "Active Mean", "Active_Mean"],
    "Idle_Mean": ["idle_mean", "Idle Mean", "Idle_Mean"],
}

CANONICAL_FEATURES = list(CANONICAL_FEATURE_ALIASES.keys())


def map_attack_family(label: str) -> str:
    upper = str(label).upper()
    if "BENIGN" in upper or "NORMAL" in upper:
        return "BENIGN"
    if "DDOS" in upper or "DOS" in upper:
        return "DDoS"
    if "PORTSCAN" in upper or "NMAP" in upper:
        return "PortScan"
    if "BOT" in upper:
        return "Bot"
    if "SQL" in upper or "XSS" in upper or "WEB" in upper:
        return "WebAttack"
    if "BRUTE" in upper or "FTP" in upper or "SSH" in upper:
        return "BruteForce"
    if "INFILT" in upper:
        return "Infiltration"
    return "OTHER"


def split_train_val_holdout(
    df: pd.DataFrame,
    group_col: str | None = None,
    time_col: str | None = None,
    val_size: float = 0.15,
    holdout_size: float = 0.20,
    random_state: int = 42,
):
    """
    Split by scenario/capture group or chronological time BEFORE any preprocessing.
    Falls back to deterministic ordered block splitting when neither group nor timestamp exists.
    """
    if group_col and group_col in df.columns and df[group_col].nunique() >= 3:
        gss_hold = GroupShuffleSplit(n_splits=1, test_size=holdout_size, random_state=random_state)
        tv_idx, hold_idx = next(gss_hold.split(df, groups=df[group_col]))
        df_tv = df.iloc[tv_idx].reset_index(drop=True)
        df_hold = df.iloc[hold_idx].reset_index(drop=True)
        rel_val = val_size / (1.0 - holdout_size)
        gss_val = GroupShuffleSplit(n_splits=1, test_size=rel_val, random_state=random_state)
        tr_idx, val_idx = next(gss_val.split(df_tv, groups=df_tv[group_col]))
        return (
            df_tv.iloc[tr_idx].reset_index(drop=True),
            df_tv.iloc[val_idx].reset_index(drop=True),
            df_hold,
            f"group_split({group_col})",
        )

    if time_col and time_col in df.columns:
        ordered = df.sort_values(time_col).reset_index(drop=True)
        n = len(ordered)
        tr_end = int(n * (1.0 - val_size - holdout_size))
        val_end = int(n * (1.0 - holdout_size))
        return (
            ordered.iloc[:tr_end].reset_index(drop=True),
            ordered.iloc[tr_end:val_end].reset_index(drop=True),
            ordered.iloc[val_end:].reset_index(drop=True),
            f"chronological_split({time_col})",
        )

    # Synthetic/tabular datasets without timestamps: assign deterministic scenario blocks per class
    # so contiguous slices go cleanly into train/val/holdout without overlapping fit statistics
    n = len(df)
    tr_end = int(n * (1.0 - val_size - holdout_size))
    val_end = int(n * (1.0 - holdout_size))
    return (
        df.iloc[:tr_end].reset_index(drop=True),
        df.iloc[tr_end:val_end].reset_index(drop=True),
        df.iloc[val_end:].reset_index(drop=True),
        "ordered_capture_block_split",
    )


def load_and_preprocess_ids2018(path: str, max_rows: int = 30000):
    """
    Leakage-free preprocessing for IDS2018/CICIDS flow CSV:
    1. Clean & standardize columns to the canonical 11 flow features.
    2. Split Train / Validation / Holdout BEFORE fitting scaler or SMOTE.
    """
    df = pd.read_csv(path, encoding="utf-8", low_memory=False)
    df.columns = df.columns.str.strip()

    if len(df) > max_rows:
        df = df.iloc[:max_rows].copy()

    label_col = "Label" if "Label" in df.columns else next(
        (c for c in df.columns if "label" in c.lower() or "class" in c.lower()), None
    )
    if not label_col:
        raise ValueError("Could not locate label column in dataset")

    # Extract canonical features cleanly
    canonical_df = pd.DataFrame(index=df.index)
    for canon, aliases in CANONICAL_FEATURE_ALIASES.items():
        matched = next((a for a in aliases if a in df.columns), None)
        if matched is None:
            raise ValueError(f"Required feature '{canon}' missing from {path}")
        canonical_df[canon] = pd.to_numeric(df[matched], errors="coerce")

    canonical_df["mapped_label"] = df[label_col].astype(str).str.strip().apply(map_attack_family)
    for meta_col in ("scenario_id", "capture_id", "Timestamp", "timestamp"):
        if meta_col in df.columns:
            canonical_df[meta_col] = df[meta_col]

    canonical_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    canonical_df.dropna(subset=CANONICAL_FEATURES + ["mapped_label"], inplace=True)
    canonical_df = canonical_df[canonical_df["mapped_label"] != "OTHER"].reset_index(drop=True)

    group_col = "scenario_id" if "scenario_id" in canonical_df.columns else (
        "capture_id" if "capture_id" in canonical_df.columns else None
    )
    time_col = "Timestamp" if "Timestamp" in canonical_df.columns else (
        "timestamp" if "timestamp" in canonical_df.columns else None
    )

    df_train, df_val, df_hold, split_strategy = split_train_val_holdout(
        canonical_df, group_col=group_col, time_col=time_col
    )

    le = LabelEncoder()
    y_train = le.fit_transform(df_train["mapped_label"])
    y_val = le.transform(df_val["mapped_label"])
    y_hold = le.transform(df_hold["mapped_label"])

    # Fit scaler STRICTLY on training rows only
    scaler = RobustScaler()
    X_train = scaler.fit_transform(df_train[CANONICAL_FEATURES].values)
    X_val = scaler.transform(df_val[CANONICAL_FEATURES].values)
    X_hold = scaler.transform(df_hold[CANONICAL_FEATURES].values)

    ref_stats = {
        col: {
            "mean": float(df_train[col].mean()),
            "std": float(max(df_train[col].std(), 1e-6)),
        }
        for col in CANONICAL_FEATURES
    }

    return {
        "X_train": X_train,
        "y_train": y_train,
        "X_val": X_val,
        "y_val": y_val,
        "X_hold": X_hold,
        "y_hold": y_hold,
        "scaler": scaler,
        "label_encoder": le,
        "features": CANONICAL_FEATURES,
        "split_strategy": split_strategy,
        "reference_stats": ref_stats,
    }
