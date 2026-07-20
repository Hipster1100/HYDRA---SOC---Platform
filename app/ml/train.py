"""
ML Training Script
==================
Trains Random Forest (supervised, 8 attack types) and
Isolation Forest (unsupervised, zero-day detection) on CICIDS2017.

Run once:  python app/ml/train.py

Dataset download (free):
  Kaggle:     https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset
  Official:   https://www.unb.ca/cic/datasets/ids-2017.html

Place all CSV files in:  data/cicids2017/
Then run this script.   The models/ directory will be created automatically.

If no dataset is found, synthetic demo data is used so you can still
run the full application immediately.
"""
import os
import sys
import glob
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from datetime import datetime
from loguru import logger
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import classification_report, accuracy_score
from imblearn.over_sampling import SMOTE

# ── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR   = Path(__file__).resolve().parents[2]
DATA_DIR   = BASE_DIR / "data" / "cicids2017"
MODEL_DIR  = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)

# ── Feature columns used from CICIDS2017 ─────────────────────────────────────
FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Flow Bytes/s", "Flow Packets/s", "Flow IAT Mean", "Flow IAT Std",
    "Fwd IAT Total", "Fwd IAT Mean", "Bwd IAT Total", "Bwd IAT Mean",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean",
    "Packet Length Std", "Packet Length Variance", "FIN Flag Count",
    "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "CWE Flag Count", "ECE Flag Count", "Down/Up Ratio",
    "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets",
    "Subflow Bwd Bytes", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "act_data_pkt_fwd", "min_seg_size_forward", "Active Mean", "Active Std",
    "Idle Mean", "Idle Std",
]

LABEL_COLUMN = "Label"

ATTACK_MAPPING = {
    # BENIGN
    "BENIGN":                     "BENIGN",
    # DoS variants
    "DoS Hulk":                   "DoS",
    "DoS GoldenEye":              "DoS",
    "DoS slowloris":              "DoS",
    "DoS Slowhttptest":           "DoS",
    # DDoS
    "DDoS":                       "DDoS",
    # PortScan
    "PortScan":                   "PortScan",
    # BruteForce
    "FTP-Patator":                "BruteForce",
    "SSH-Patator":                "BruteForce",
    # WebAttack — em-dash (correct UTF-8)
    "Web Attack \u2013 Brute Force":    "WebAttack",
    "Web Attack \u2013 XSS":             "WebAttack",
    "Web Attack \u2013 Sql Injection":   "WebAttack",
    # WebAttack — garbled latin-1 variants (CICIDS2017 encoding bug)
    "Web Attack \ufffd Brute Force":  "WebAttack",
    "Web Attack \ufffd XSS":           "WebAttack",
    "Web Attack \ufffd Sql Injection": "WebAttack",
    # Also handle plain ASCII dash variant
    "Web Attack - Brute Force":   "WebAttack",
    "Web Attack - XSS":           "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    # Bot
    "Bot":                        "Botnet",
    # Rare
    "Infiltration":               "Infiltration",
    "Heartbleed":                 "Heartbleed",
}


# ═══════════════════════════════════════════════════════════════════════════════
# 1. Data loading
# ═══════════════════════════════════════════════════════════════════════════════

def load_cicids_data() -> pd.DataFrame:
    """Load all CICIDS2017 CSV files from data/cicids2017/."""
    csv_files = glob.glob(str(DATA_DIR / "*.csv"))
    if not csv_files:
        logger.warning(
            "No CICIDS2017 CSVs found in data/cicids2017/ — generating synthetic demo data.\n"
            "Download from: https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset"
        )
        return generate_synthetic_data()

    logger.info(f"Loading {len(csv_files)} CSV file(s)...")
    dfs = []
    for f in csv_files:
        try:
            df = pd.read_csv(f, encoding="utf-8", low_memory=False)
        except UnicodeDecodeError:
            df = pd.read_csv(f, encoding="latin-1", low_memory=False)
        # Strip leading/trailing whitespace from ALL column names (CICIDS2017 quirk)
        df.columns = df.columns.str.strip()
        # Normalise label column name variations
        if " Label" in df.columns:
            df.rename(columns={" Label": "Label"}, inplace=True)
        dfs.append(df)
        logger.info(f"  Loaded {len(df):,} rows from {Path(f).name}")
    data = pd.concat(dfs, ignore_index=True)
    logger.info(f"Total: {len(data):,} rows from {len(csv_files)} files")
    return data


def generate_synthetic_data(n=50000) -> pd.DataFrame:
    """
    Create realistic synthetic data for demo/testing when the real
    CICIDS2017 dataset is not available.
    """
    np.random.seed(42)
    rng = np.random.default_rng(42)

    labels = ["BENIGN","DoS","DDoS","PortScan","BruteForce",
              "WebAttack","Botnet","Infiltration","Heartbleed"]
    weights = [0.585, 0.10, 0.08, 0.07, 0.06, 0.04, 0.03, 0.02, 0.015]
    chosen_labels = rng.choice(labels, size=n, p=weights)

    rows = []
    for label in chosen_labels:
        base = _base_features(label, rng)
        rows.append(base)

    df = pd.DataFrame(rows, columns=FEATURES)
    df[LABEL_COLUMN] = chosen_labels
    logger.info(f"Generated {n:,} synthetic samples")
    return df


def _base_features(label: str, rng) -> list:
    """Generate plausible feature values per attack type (all 56 CICIDS features)."""
    if label == "BENIGN":
        flow_dur   = rng.integers(1000, 5_000_000)
        fwd_pkts   = rng.integers(2, 20)
        bwd_pkts   = rng.integers(2, 20)
        pkt_len    = rng.integers(100, 1400)
        flow_bps   = rng.uniform(500, 50_000)
        syn_flags  = 1; ack_flags = 1; fin_flags = 1
        rst_flags  = 0; psh_flags = 1; iat_mean = rng.uniform(5000, 500_000)
        init_fwd   = rng.integers(8192, 65535)
        init_bwd   = rng.integers(8192, 65535)
        act_mean   = rng.uniform(50_000, 500_000)
        idle_mean  = rng.uniform(100_000, 1_000_000)
    elif label == "DoS":
        flow_dur   = rng.integers(100, 100_000)
        fwd_pkts   = rng.integers(500, 5000)
        bwd_pkts   = rng.integers(0, 5)
        pkt_len    = rng.integers(40, 100)
        flow_bps   = rng.uniform(5_000_000, 100_000_000)
        syn_flags  = rng.integers(200, 2000); ack_flags = 0; fin_flags = 0
        rst_flags  = rng.integers(0, 50); psh_flags = 0
        iat_mean   = rng.uniform(10, 500)
        init_fwd   = rng.integers(0, 1024)
        init_bwd   = 0
        act_mean   = rng.uniform(100, 5_000)
        idle_mean  = rng.uniform(0, 1_000)
    elif label == "DDoS":
        flow_dur   = rng.integers(50, 50_000)
        fwd_pkts   = rng.integers(200, 3000)
        bwd_pkts   = rng.integers(0, 10)
        pkt_len    = rng.integers(40, 120)
        flow_bps   = rng.uniform(10_000_000, 500_000_000)
        syn_flags  = rng.integers(100, 1500); ack_flags = 0; fin_flags = 0
        rst_flags  = rng.integers(0, 20); psh_flags = 0
        iat_mean   = rng.uniform(5, 200)
        init_fwd   = rng.integers(0, 512)
        init_bwd   = 0
        act_mean   = rng.uniform(50, 2_000)
        idle_mean  = rng.uniform(0, 500)
    elif label == "PortScan":
        flow_dur   = rng.integers(1, 10_000)
        fwd_pkts   = rng.integers(1, 3)
        bwd_pkts   = rng.integers(0, 2)
        pkt_len    = rng.integers(40, 80)
        flow_bps   = rng.uniform(100, 5_000)
        syn_flags  = 1; ack_flags = 0; fin_flags = 0
        rst_flags  = rng.integers(0, 2); psh_flags = 0
        iat_mean   = rng.uniform(1, 1000)
        init_fwd   = rng.integers(1024, 8192)
        init_bwd   = 0
        act_mean   = rng.uniform(1, 500)
        idle_mean  = rng.uniform(0, 100)
    elif label == "BruteForce":
        flow_dur   = rng.integers(50_000, 500_000)
        fwd_pkts   = rng.integers(10, 80)
        bwd_pkts   = rng.integers(5, 50)
        pkt_len    = rng.integers(80, 400)
        flow_bps   = rng.uniform(5_000, 80_000)
        syn_flags  = rng.integers(1, 5); ack_flags = rng.integers(5, 50)
        fin_flags  = rng.integers(0, 3); rst_flags = rng.integers(0, 5)
        psh_flags  = rng.integers(5, 30)
        iat_mean   = rng.uniform(5_000, 100_000)
        init_fwd   = rng.integers(4096, 32768)
        init_bwd   = rng.integers(4096, 32768)
        act_mean   = rng.uniform(10_000, 200_000)
        idle_mean  = rng.uniform(50_000, 500_000)
    elif label == "WebAttack":
        flow_dur   = rng.integers(10_000, 300_000)
        fwd_pkts   = rng.integers(5, 50)
        bwd_pkts   = rng.integers(3, 30)
        pkt_len    = rng.integers(200, 1200)
        flow_bps   = rng.uniform(10_000, 200_000)
        syn_flags  = 1; ack_flags = rng.integers(3, 25)
        fin_flags  = 1; rst_flags = 0
        psh_flags  = rng.integers(3, 20)
        iat_mean   = rng.uniform(10_000, 200_000)
        init_fwd   = rng.integers(8192, 65535)
        init_bwd   = rng.integers(8192, 65535)
        act_mean   = rng.uniform(20_000, 300_000)
        idle_mean  = rng.uniform(10_000, 200_000)
    elif label == "Botnet":
        flow_dur   = rng.integers(100_000, 5_000_000)
        fwd_pkts   = rng.integers(10, 100)
        bwd_pkts   = rng.integers(10, 100)
        pkt_len    = rng.integers(60, 800)
        flow_bps   = rng.uniform(500, 20_000)
        syn_flags  = rng.integers(0, 3); ack_flags = rng.integers(5, 30)
        fin_flags  = rng.integers(0, 3); rst_flags = 0
        psh_flags  = rng.integers(2, 15)
        iat_mean   = rng.uniform(50_000, 1_000_000)
        init_fwd   = rng.integers(8192, 65535)
        init_bwd   = rng.integers(8192, 65535)
        act_mean   = rng.uniform(100_000, 2_000_000)
        idle_mean  = rng.uniform(500_000, 5_000_000)
    elif label == "Infiltration":
        # Slow, stealthy — mimics legitimate traffic but slightly off
        flow_dur   = rng.integers(500_000, 10_000_000)
        fwd_pkts   = rng.integers(20, 150)
        bwd_pkts   = rng.integers(15, 120)
        pkt_len    = rng.integers(200, 1400)
        flow_bps   = rng.uniform(1_000, 30_000)
        syn_flags  = 1; ack_flags = rng.integers(10, 80)
        fin_flags  = 1; rst_flags = rng.integers(0, 3)
        psh_flags  = rng.integers(5, 40)
        iat_mean   = rng.uniform(100_000, 2_000_000)
        init_fwd   = rng.integers(16384, 65535)
        init_bwd   = rng.integers(16384, 65535)
        act_mean   = rng.uniform(200_000, 3_000_000)
        idle_mean  = rng.uniform(1_000_000, 10_000_000)
    elif label == "Heartbleed":
        # Very short flows with specific OpenSSL heartbeat pattern
        flow_dur   = rng.integers(500, 50_000)
        fwd_pkts   = rng.integers(3, 15)
        bwd_pkts   = rng.integers(2, 10)
        pkt_len    = rng.integers(50, 200)
        flow_bps   = rng.uniform(500, 10_000)
        syn_flags  = 1; ack_flags = rng.integers(2, 10)
        fin_flags  = 0; rst_flags = 0
        psh_flags  = rng.integers(2, 8)
        iat_mean   = rng.uniform(1_000, 50_000)
        init_fwd   = rng.integers(256, 4096)
        init_bwd   = rng.integers(256, 4096)
        act_mean   = rng.uniform(500, 10_000)
        idle_mean  = rng.uniform(100, 5_000)
    else:
        flow_dur   = rng.integers(10_000, 1_000_000)
        fwd_pkts   = rng.integers(5, 200)
        bwd_pkts   = rng.integers(5, 200)
        pkt_len    = rng.integers(60, 1000)
        flow_bps   = rng.uniform(1_000, 500_000)
        syn_flags  = 1; ack_flags = 1; fin_flags = 0
        rst_flags  = 0; psh_flags = 1
        iat_mean   = rng.uniform(1_000, 100_000)
        init_fwd   = rng.integers(4096, 65535)
        init_bwd   = rng.integers(4096, 65535)
        act_mean   = rng.uniform(10_000, 500_000)
        idle_mean  = rng.uniform(10_000, 1_000_000)

    fwd_total  = fwd_pkts * pkt_len
    bwd_total  = bwd_pkts * pkt_len
    iat_std    = iat_mean * rng.uniform(0.1, 0.8)
    pkt_std    = pkt_len  * rng.uniform(0.05, 0.4)

    row = [
        # 0-4: flow basics
        flow_dur, fwd_pkts, bwd_pkts, fwd_total, bwd_total,
        # 5-10: packet length per direction
        pkt_len, max(40, pkt_len//4), pkt_len * 0.75,
        pkt_len, max(40, pkt_len//4), pkt_len * 0.70,
        # 11-12: flow rates
        flow_bps, (fwd_pkts + bwd_pkts) * 1e6 / max(flow_dur, 1),
        # 13-18: IAT stats
        iat_mean, iat_std,
        fwd_pkts * iat_mean, iat_mean,
        bwd_pkts * iat_mean, iat_mean,
        # 19-22: flag booleans
        int(psh_flags > 0), int(psh_flags > 0), 0, 0,
        # 23-26: header lengths + per-direction pps
        fwd_pkts * 20, bwd_pkts * 20,
        fwd_pkts * 1e6 / max(flow_dur, 1), bwd_pkts * 1e6 / max(flow_dur, 1),
        # 27-31: packet length stats
        max(40, pkt_len // 4), pkt_len, pkt_len * 0.75, pkt_std, pkt_std ** 2,
        # 32-40: TCP flags
        fin_flags, syn_flags, rst_flags, psh_flags, ack_flags, 0, 0, 0,
        # 40: down/up ratio
        bwd_pkts / max(fwd_pkts, 1),
        # 41-43: average sizes
        pkt_len * 0.80, pkt_len * 0.75, pkt_len * 0.65,
        # 44-47: subflow stats
        fwd_pkts, fwd_total, bwd_pkts, bwd_total,
        # 48-49: init window bytes
        init_fwd, init_bwd,
        # 50-51: act_data_pkt_fwd, min_seg_size_forward
        max(1, fwd_pkts // 2), 20,
        # 52-55: active/idle stats
        act_mean, act_mean * rng.uniform(0.05, 0.3),
        idle_mean, idle_mean * rng.uniform(0.05, 0.3),
    ]
    return row[:len(FEATURES)]   # trim to exact length


# ═══════════════════════════════════════════════════════════════════════════════
# 2. Preprocessing
# ═══════════════════════════════════════════════════════════════════════════════

def preprocess(df: pd.DataFrame):
    # Map detailed labels → grouped labels
    if LABEL_MAPPING_NEEDED(df):
        df[LABEL_COLUMN] = df[LABEL_COLUMN].map(
            lambda x: ATTACK_MAPPING.get(x, x)
        )

    # Keep only known attack types
    known = set(ATTACK_MAPPING.values())
    df = df[df[LABEL_COLUMN].isin(known)].copy()

    # Select features that exist in this dataframe
    available = [c for c in FEATURES if c in df.columns]
    X = df[available].copy()

    # Fill infinities & NaN
    X.replace([np.inf, -np.inf], np.nan, inplace=True)
    X.fillna(X.median(numeric_only=True), inplace=True)
    X = X.clip(-1e9, 1e9)

    y = df[LABEL_COLUMN].values
    return X, y, available


def LABEL_MAPPING_NEEDED(df):
    """Check if raw CICIDS labels (with spaces) are present."""
    return df[LABEL_COLUMN].str.contains(" ").any() if LABEL_COLUMN in df else False


# ═══════════════════════════════════════════════════════════════════════════════
# 3. Training
# ═══════════════════════════════════════════════════════════════════════════════

# Classes that receive boosted weight to counter extreme imbalance.
# Infiltration and Heartbleed are very rare even in CICIDS2017 and easily
# fall to F1=0.  Give them 8× the weight of normal classes.
_BOOST_WEIGHT = 8.0
_BOOST_CLASSES = {"Infiltration", "Heartbleed"}


def _build_class_weight_dict(le) -> dict:
    """Return {encoded_label: weight} with boosted rare classes."""
    weights = {}
    for i, cls_name in enumerate(le.classes_):
        weights[i] = _BOOST_WEIGHT if cls_name in _BOOST_CLASSES else 1.0
    return weights


def train_random_forest(X_train, y_train, X_test, y_test, le=None):
    logger.info("Training Random Forest…")
    cw = _build_class_weight_dict(le) if le is not None else "balanced"
    logger.info(f"Class weights: {cw}")
    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=25,
        min_samples_split=5,
        class_weight=cw,
        random_state=42,
        n_jobs=-1,
        verbose=0,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    logger.info(f"Random Forest accuracy: {acc:.4f}")
    logger.info("\n" + classification_report(y_test, y_pred))
    return clf, acc


def train_isolation_forest(X_train):
    logger.info("Training Isolation Forest…")
    iso = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_train)
    logger.info("Isolation Forest trained")
    return iso


# ═══════════════════════════════════════════════════════════════════════════════
# 4. Main
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    logger.info("=" * 60)
    logger.info("   HYDRA SOC — ML Training Started")
    logger.info("=" * 60)
    started_at = datetime.now()

    # Load data
    df = load_cicids_data()
    # Stratified downsample: keep ALL rare-class rows, fill the rest from majority classes.
    # CICIDS2017 has only 36 Infiltration + 11 Heartbleed rows — naive sampling loses them.
    TARGET_ROWS = 750_000
    if len(df) > TARGET_ROWS:
        logger.info(f"Stratified downsample from {len(df):,} → {TARGET_ROWS:,}")
        # Map labels first so we can identify rare grouped classes
        df_mapped_labels = df[LABEL_COLUMN].str.strip().map(
            lambda x: ATTACK_MAPPING.get(x, x)
        )
        RARE_CLASSES = {"Infiltration", "Heartbleed", "WebAttack", "Botnet"}
        rare_mask = df_mapped_labels.isin(RARE_CLASSES)
        rare_df   = df[rare_mask]           # keep EVERY rare row
        common_df = df[~rare_mask]
        remaining = TARGET_ROWS - len(rare_df)
        if remaining > 0 and len(common_df) > remaining:
            common_df = common_df.sample(n=remaining, random_state=42)
        df = pd.concat([rare_df, common_df], ignore_index=True)
        logger.info(f"Downsampled to {len(df):,} (kept all {len(rare_df):,} rare-class rows)")
    using_synthetic = (LABEL_COLUMN not in df.columns or
                       not df[LABEL_COLUMN].str.contains(" ", na=False).any())

    # Preprocess
    X, y, feature_names = preprocess(df)
    n_samples = len(X)
    logger.info(f"Features: {len(feature_names)}, Samples: {n_samples:,}")

    # Encode labels
    le = LabelEncoder()
    y_enc = le.fit_transform(y)
    classes = list(le.classes_)
    logger.info(f"Classes ({len(classes)}): {classes}")

    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y_enc, test_size=0.2, random_state=42, stratify=y_enc
    )

    # SMOTE — target Infiltration and Heartbleed specifically.
    # Real CICIDS2017 has only 36 Infiltration + 11 Heartbleed samples.
    # We upsample rare classes to at least 25% of the majority class count
    # but cap k_neighbors to min(class_size-1, 5) to avoid SMOTE errors
    # on classes with fewer than 6 samples.
    try:
        from collections import Counter
        counts = Counter(y_train)
        majority_count = max(counts.values())
        target_count   = max(int(majority_count * 0.25), 500)
        rare_indices   = {
            i for i, name in enumerate(le.classes_)
            if name in _BOOST_CLASSES
        }
        strategy = {
            cls: max(target_count, cnt)
            for cls, cnt in counts.items()
            if cls in rare_indices
        }

        # k_neighbors must be < smallest class size being resampled
        min_class_size = min(
            counts[cls] for cls in strategy if cls in counts
        ) if strategy else 6
        k = max(1, min(5, min_class_size - 1))

        if strategy:
            logger.info(f"SMOTE strategy (rare classes, k={k}): {strategy}")
            sm = SMOTE(random_state=42, sampling_strategy=strategy, k_neighbors=k)
        else:
            logger.info("SMOTE: rare classes already have enough samples, using auto")
            sm = SMOTE(random_state=42)
        X_train, y_train = sm.fit_resample(X_train, y_train)
        logger.info(f"SMOTE applied — new training size: {len(X_train):,}")
    except Exception as e:
        logger.warning(f"SMOTE skipped: {e}")

    # Train models
    rf_model, rf_acc = train_random_forest(X_train, y_train, X_test, y_test, le=le)
    iso_model = train_isolation_forest(X_train)

    # Per-class F1 for training report
    y_pred = rf_model.predict(X_test)
    report_dict = classification_report(y_test, y_pred,
                                        target_names=le.inverse_transform(sorted(set(y_test))),
                                        output_dict=True)

    # Save models
    joblib.dump(rf_model,      MODEL_DIR / "random_forest.pkl")
    joblib.dump(iso_model,     MODEL_DIR / "isolation_forest.pkl")
    joblib.dump(le,            MODEL_DIR / "label_encoder.pkl")
    joblib.dump(scaler,        MODEL_DIR / "scaler.pkl")
    joblib.dump(feature_names, MODEL_DIR / "feature_names.pkl")

    # Save training report (used by /api/ml/info and dashboard badge)
    training_report = {
        "trained_at":       started_at.isoformat(),
        "completed_at":     datetime.now().isoformat(),
        "accuracy":         round(rf_acc, 4),
        "accuracy_pct":     f"{rf_acc:.1%}",
        "samples":          n_samples,
        "features":         len(feature_names),
        "classes":          classes,
        "n_classes":        len(classes),
        "using_synthetic":  using_synthetic,
        "per_class_f1":     {
            cls: round(report_dict[cls]["f1-score"], 4)
            for cls in report_dict
            if cls not in ("accuracy", "macro avg", "weighted avg")
        },
    }
    report_path = MODEL_DIR / "training_report.json"
    with open(report_path, "w") as f:
        json.dump(training_report, f, indent=2)

    logger.success(f"Training report saved to {report_path}")
    logger.success(f"Random Forest accuracy: {rf_acc:.4f} ({rf_acc:.1%})")
    logger.success(f"Models saved to {MODEL_DIR}")
    logger.info("=" * 60)
    logger.info("   Training Complete — Run: python run.py")
    logger.info("=" * 60)


if __name__ == "__main__":
    main()
