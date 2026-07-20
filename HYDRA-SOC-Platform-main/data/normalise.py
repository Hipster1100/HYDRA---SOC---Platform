"""
Dataset Normalisation Engine
============================
Phase 0 of the Roadmap:
Standardises features and attack labels from different external datasets
(UNSW-NB15, CIC-DoS2017) to match the strict 56-feature schema of CICIDS2017.

This prevents the models from overfitting to the original lab environment
and delivers the "Multi-Dataset Training" claim.
"""
import pandas as pd
import numpy as np
from pathlib import Path
from loguru import logger

# ── Paths ────────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = BASE_DIR / "data" / "cicids2017" # Storing in same dir to be picked up by train.py

UNSW_DIR = Path(r"C:\Users\abhin\Downloads\archive (2)")
CICDOS_DIR = Path(r"C:\Users\abhin\Downloads\archive (3)")
CIC2018_DIR = Path(r"C:\Users\abhin\Downloads\archive (4)")


# ── The exact 56 features the model expects ──────────────────────────────────
FEATURES_56 = [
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


def normalise_cicdos():
    logger.info("Processing CIC-DoS2017...")
    pq_file = CICDOS_DIR / "cicdos2017.parquet"
    if not pq_file.exists():
        logger.warning(f"File not found: {pq_file}")
        return

    # Load data
    df = pd.read_parquet(pq_file)
    logger.info(f"Loaded {len(df):,} rows from CIC-DoS2017")

    # Map column names
    col_map = {
        "Fwd Packets Length Total": "Total Length of Fwd Packets",
        "Bwd Packets Length Total": "Total Length of Bwd Packets",
    }
    df.rename(columns=col_map, inplace=True)

    # Ensure all 56 features exist
    out_df = pd.DataFrame()
    for col in FEATURES_56:
        if col in df.columns:
            out_df[col] = df[col]
        else:
            out_df[col] = 0.0

    # Normalise Labels
    # CIC-DoS labels: Benign, ddossim, slowread, slowloris, slowheaders, hulk, rudy, goldeneye, slowbody2
    def map_label(l):
        l = str(l).lower()
        if "benign" in l: return "BENIGN"
        return "DoS" # All others are DoS variants
    
    out_df["Label"] = df["Label"].apply(map_label)
    
    # Save
    out_path = OUTPUT_DIR / "cicdos2017_normalised.csv"
    out_df.to_csv(out_path, index=False)
    logger.info(f"Saved {len(out_df):,} rows to {out_path.name}")


def normalise_unsw():
    logger.info("Processing UNSW-NB15...")
    
    # Check for features file to know the header
    feats_file = UNSW_DIR / "NUSW-NB15_features.csv"
    headers = []
    if feats_file.exists():
        fdf = pd.read_csv(feats_file, encoding='latin1')
        headers = fdf['Name'].tolist()

    csv_files = list(UNSW_DIR.glob("UNSW-NB15_[1-4].csv"))
    if not csv_files:
        logger.warning("No UNSW-NB15 CSV files found")
        return

    dfs = []
    for f in csv_files:
        if headers:
            df = pd.read_csv(f, names=headers, low_memory=False)
        else:
            df = pd.read_csv(f, low_memory=False)
        
        # Mapping column names from UNSW to CIC features where possible
        unsw_map = {
            "dur": "Flow Duration",
            "Spkts": "Total Fwd Packets",
            "Dpkts": "Total Backward Packets",
            "sbytes": "Total Length of Fwd Packets",
            "dbytes": "Total Length of Bwd Packets",
            "Sintpkt": "Flow IAT Mean",
            "Sload": "Flow Bytes/s",
            "sinpkt": "Fwd IAT Mean",
            "dinpkt": "Bwd IAT Mean",
            "synack": "SYN Flag Count",
            "ackdat": "ACK Flag Count",
            "smeansz": "Fwd Packet Length Mean",
            "dmeansz": "Bwd Packet Length Mean",
            "attack_cat": "Label"
        }
        
        # Lowercase mapping since headers sometimes switch case
        lower_headers = {c.lower(): c for c in df.columns}
        final_map = {}
        for src, dst in unsw_map.items():
            if src.lower() in lower_headers:
                final_map[lower_headers[src.lower()]] = dst
                
        df.rename(columns=final_map, inplace=True)
        
        # Drop duplicate columns if any to prevent ValueError during reindex
        df = df.loc[:, ~df.columns.duplicated()]
        
        out_df = pd.DataFrame()
        for col in FEATURES_56:
            if col in df.columns:
                out_df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
            else:
                out_df[col] = 0.0

        # Map labels
        def map_unsw_label(l):
            l = str(l).strip().lower()
            if l == "normal" or l == "nan": return "BENIGN"
            if l == "dos": return "DoS"
            if l in ["fuzzers", "reconnaissance"]: return "PortScan"
            if l == "exploits": return "WebAttack" # closest approximation
            if l in ["backdoors", "generic", "shellcode"]: return "Infiltration"
            if l == "worms": return "Botnet" # closest approximation
            return "BENIGN"

        label_col = "Label" if "Label" in df.columns else "attack_cat" if "attack_cat" in df.columns else None
        if label_col:
            out_df["Label"] = df[label_col].apply(map_unsw_label)
        else:
            out_df["Label"] = "BENIGN"
        
        dfs.append(out_df)

    if dfs:
        final_df = pd.concat(dfs, ignore_index=True)
        out_path = OUTPUT_DIR / "unsw_nb15_normalised.csv"
        # Take a subset if it's too huge, so training doesn't OOM
        if len(final_df) > 1000000:
            final_df = final_df.sample(1000000, random_state=42)
        final_df.to_csv(out_path, index=False)
        logger.info(f"Saved {len(final_df):,} rows to {out_path.name}")


def normalise_cic2018():
    logger.info("Processing CSE-CIC-IDS2018...")
    csv_files = list(CIC2018_DIR.glob("*.csv"))
    if not csv_files:
        logger.warning(f"No CIC-IDS2018 CSV files found in {CIC2018_DIR}")
        return

    # Map abbreviated CICFlowMeter 2018 headers to full CICIDS 2017 feature names
    col_map = {
        "Tot Fwd Pkts": "Total Fwd Packets",
        "Tot Bwd Pkts": "Total Backward Packets",
        "TotLen Fwd Pkts": "Total Length of Fwd Packets",
        "TotLen Bwd Pkts": "Total Length of Bwd Packets",
        "Fwd Pkt Len Max": "Fwd Packet Length Max",
        "Fwd Pkt Len Min": "Fwd Packet Length Min",
        "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
        "Fwd Pkt Len Std": "Fwd Packet Length Std",
        "Bwd Pkt Len Max": "Bwd Packet Length Max",
        "Bwd Pkt Len Min": "Bwd Packet Length Min",
        "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
        "Flow Byts/s": "Flow Bytes/s",
        "Flow Pkts/s": "Flow Packets/s",
        "Fwd IAT Tot": "Fwd IAT Total",
        "Bwd IAT Tot": "Bwd IAT Total",
        "Fwd Header Len": "Fwd Header Length",
        "Bwd Header Len": "Bwd Header Length",
        "Pkt Len Min": "Min Packet Length",
        "Pkt Len Max": "Max Packet Length",
        "Pkt Len Mean": "Packet Length Mean",
        "Pkt Len Std": "Packet Length Std",
        "Pkt Len Var": "Packet Length Variance",
        "FIN Flag Cnt": "FIN Flag Count",
        "SYN Flag Cnt": "SYN Flag Count",
        "RST Flag Cnt": "RST Flag Count",
        "PSH Flag Cnt": "PSH Flag Count",
        "ACK Flag Cnt": "ACK Flag Count",
        "URG Flag Cnt": "URG Flag Count",
        "ECE Flag Cnt": "ECE Flag Count",
        "Pkt Size Avg": "Average Packet Size",
        "Fwd Seg Size Avg": "Avg Fwd Segment Size",
        "Bwd Seg Size Avg": "Avg Bwd Segment Size",
        "Subflow Fwd Byts": "Subflow Fwd Bytes",
        "Subflow Bwd Byts": "Subflow Bwd Bytes",
        "Init Fwd Win Byts": "Init_Win_bytes_forward",
        "Init Bwd Win Byts": "Init_Win_bytes_backward",
        "Fwd Act Data Pkts": "act_data_pkt_fwd",
        "Fwd Seg Size Min": "min_seg_size_forward",
    }

    dfs = []
    # CICIDS2018 is massive (~16M rows). We'll chunk it and heavily downsample benign traffic
    # while keeping as many attacks as possible to prevent memory exhaustion and class imbalance.
    for f in csv_files:
        logger.info(f"  Reading {f.name}...")
        try:
            # Low_memory=False to avoid DtypeWarning on mixed type columns (like Label)
            df = pd.read_csv(f, low_memory=False)
            
            # Map column names explicitly
            df.rename(columns=col_map, inplace=True)
            
            # Map Label
            def map_18_label(l):
                l_str = str(l).strip().lower()
                if "benign" in l_str: return "BENIGN"
                if "bot" in l_str: return "Botnet"
                if "brute" in l_str or "ftp-patator" in l_str or "ssh-patator" in l_str: return "BruteForce"
                if "dos" in l_str or "ddos" in l_str: return "DDoS" if "ddos" in l_str else "DoS"
                if "infil" in l_str: return "Infiltration"
                if "web" in l_str or "sql" in l_str or "xss" in l_str: return "WebAttack"
                return str(l).strip() # Fallback
                
            df["Label"] = df["Label"].apply(map_18_label)
            
            # Ensure 56 features
            out_df = pd.DataFrame()
            for col in FEATURES_56:
                if col in df.columns:
                    out_df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
                else:
                    out_df[col] = 0.0
            out_df["Label"] = df["Label"]
            
            # Sub-sample: Keep all malicious, sample 5% of benign
            malicious = out_df[out_df["Label"] != "BENIGN"]
            benign = out_df[out_df["Label"] == "BENIGN"]
            if len(benign) > 0:
                benign = benign.sample(frac=0.05, random_state=42)
                
            out_df = pd.concat([malicious, benign])
            dfs.append(out_df)
            
        except Exception as e:
            logger.error(f"  Failed parsing {f.name}: {e}")

    if dfs:
        final_df = pd.concat(dfs, ignore_index=True)
        # Final cap at 1.5M rows for reasonable training time
        if len(final_df) > 1500000:
            final_df = final_df.sample(1500000, random_state=42)
            
        out_path = OUTPUT_DIR / "cicids2018_normalised.csv"
        final_df.to_csv(out_path, index=False)
        logger.info(f"Saved {len(final_df):,} rows to {out_path.name}")



if __name__ == "__main__":
    logger.info("Starting Dataset Normalisation Engine...")
    normalise_cicdos()
    normalise_unsw()
    normalise_cic2018()
    logger.info("Normalisation complete. You can now run the ML training pipeline.")
