"""
Traffic Simulator
=================
Generates realistic demo traffic to populate the dashboard.
Run in a separate terminal: python app/utils/simulator.py

Simulates:
- Network flows (normal + attacks)  — all 56 CICIDS2017 features populated
- User behaviour events (normal + suspicious)
"""
import time
import random
import os
import requests
from datetime import datetime
from loguru import logger

API_BASE = f"http://127.0.0.1:{os.getenv('FLASK_PORT', 5005)}/api"

# Internal service key — must match SERVICE_API_KEY in .env / auth.py default
_SERVICE_KEY = os.getenv("SERVICE_API_KEY", "soc-internal-service-key")
_SERVICE_HEADERS = {"X-Service-Key": _SERVICE_KEY}

MALICIOUS_IPS = [
    "185.220.101.42", "45.33.32.156",  "103.21.244.0",
    "198.51.100.14",  "203.0.113.195", "91.108.4.1",
    "80.82.77.139",   "171.25.193.20", "176.10.104.240",
]

INTERNAL_IPS = [f"10.0.0.{i}" for i in range(1, 50)]

USERS = [
    {"username": "alice.johnson", "department": "Finance",   "user_id": "u001"},
    {"username": "bob.smith",     "department": "IT",        "user_id": "u002"},
    {"username": "carol.white",   "department": "HR",        "user_id": "u003"},
    {"username": "dave.lee",      "department": "Executive", "user_id": "u004"},
    {"username": "eve.davis",     "department": "Sales",     "user_id": "u005"},
]


# ── Full 56-feature profiles per attack type ──────────────────────────────────
# All values are realistic ranges drawn from CICIDS2017 dataset statistics.
# Each profile is a dict keyed by the exact CICIDS2017 feature names used
# by the ML model.

def _rnd(lo, hi):
    """Uniform float in [lo, hi]."""
    return random.uniform(lo, hi)


def _rni(lo, hi):
    """Uniform int in [lo, hi]."""
    return random.randint(lo, hi)


def _build_features(
    flow_dur, fwd_pkts, bwd_pkts, pkt_len,
    flow_bps, syn, ack, fin, rst, psh,
    iat_mean, iat_std,
    init_fwd, init_bwd,
    act_mean, act_std, idle_mean, idle_std,
    down_up_ratio=None,
) -> dict:
    """Construct the full 56-feature dict from high-level values."""
    fwd_total = fwd_pkts * pkt_len
    bwd_total = bwd_pkts * pkt_len
    pkt_std   = pkt_len * _rnd(0.05, 0.35)
    fwd_pps   = fwd_pkts * 1e6 / max(flow_dur, 1)
    bwd_pps   = bwd_pkts * 1e6 / max(flow_dur, 1)
    dur_ratio = bwd_pkts / max(fwd_pkts, 1) if down_up_ratio is None else down_up_ratio

    return {
        "Flow Duration":                flow_dur,
        "Total Fwd Packets":            fwd_pkts,
        "Total Backward Packets":       bwd_pkts,
        "Total Length of Fwd Packets":  fwd_total,
        "Total Length of Bwd Packets":  bwd_total,
        "Fwd Packet Length Max":        pkt_len,
        "Fwd Packet Length Min":        max(40, pkt_len // 4),
        "Fwd Packet Length Mean":       pkt_len * 0.75,
        "Bwd Packet Length Max":        pkt_len,
        "Bwd Packet Length Min":        max(40, pkt_len // 4),
        "Bwd Packet Length Mean":       pkt_len * 0.70,
        "Flow Bytes/s":                 flow_bps,
        "Flow Packets/s":               (fwd_pkts + bwd_pkts) * 1e6 / max(flow_dur, 1),
        "Flow IAT Mean":                iat_mean,
        "Flow IAT Std":                 iat_std,
        "Fwd IAT Total":                fwd_pkts * iat_mean,
        "Fwd IAT Mean":                 iat_mean,
        "Bwd IAT Total":                bwd_pkts * iat_mean,
        "Bwd IAT Mean":                 iat_mean,
        "Fwd PSH Flags":                int(psh > 0),
        "Bwd PSH Flags":                int(psh > 0),
        "Fwd URG Flags":                0,
        "Bwd URG Flags":                0,
        "Fwd Header Length":            fwd_pkts * 20,
        "Bwd Header Length":            bwd_pkts * 20,
        "Fwd Packets/s":                fwd_pps,
        "Bwd Packets/s":                bwd_pps,
        "Min Packet Length":            max(40, pkt_len // 4),
        "Max Packet Length":            pkt_len,
        "Packet Length Mean":           pkt_len * 0.75,
        "Packet Length Std":            pkt_std,
        "Packet Length Variance":       pkt_std ** 2,
        "FIN Flag Count":               fin,
        "SYN Flag Count":               syn,
        "RST Flag Count":               rst,
        "PSH Flag Count":               psh,
        "ACK Flag Count":               ack,
        "URG Flag Count":               0,
        "CWE Flag Count":               0,
        "ECE Flag Count":               0,
        "Down/Up Ratio":                dur_ratio,
        "Average Packet Size":          pkt_len * 0.80,
        "Avg Fwd Segment Size":         pkt_len * 0.75,
        "Avg Bwd Segment Size":         pkt_len * 0.65,
        "Subflow Fwd Packets":          fwd_pkts,
        "Subflow Fwd Bytes":            fwd_total,
        "Subflow Bwd Packets":          bwd_pkts,
        "Subflow Bwd Bytes":            bwd_total,
        "Init_Win_bytes_forward":       init_fwd,
        "Init_Win_bytes_backward":      init_bwd,
        "act_data_pkt_fwd":             max(1, fwd_pkts // 2),
        "min_seg_size_forward":         20,
        "Active Mean":                  act_mean,
        "Active Std":                   act_std,
        "Idle Mean":                    idle_mean,
        "Idle Std":                     idle_std,
    }


def _profile_dos() -> dict:
    flow_dur = _rni(1_000, 100_000)
    fwd_pkts = _rni(500, 5000)
    pkt_len  = _rni(40, 100)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=_rni(0, 5),
        pkt_len=pkt_len, flow_bps=_rnd(5e6, 100e6),
        syn=_rni(200, 2000), ack=0, fin=0, rst=_rni(0, 50), psh=0,
        iat_mean=_rnd(10, 500), iat_std=_rnd(5, 200),
        init_fwd=_rni(0, 1024), init_bwd=0,
        act_mean=_rnd(100, 5000), act_std=_rnd(10, 500),
        idle_mean=_rnd(0, 1000), idle_std=_rnd(0, 200),
    )


def _profile_ddos() -> dict:
    flow_dur = _rni(50, 50_000)
    fwd_pkts = _rni(200, 3000)
    pkt_len  = _rni(40, 120)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=_rni(0, 10),
        pkt_len=pkt_len, flow_bps=_rnd(10e6, 500e6),
        syn=_rni(100, 1500), ack=0, fin=0, rst=_rni(0, 20), psh=0,
        iat_mean=_rnd(5, 200), iat_std=_rnd(2, 80),
        init_fwd=_rni(0, 512), init_bwd=0,
        act_mean=_rnd(50, 2000), act_std=_rnd(5, 200),
        idle_mean=_rnd(0, 500), idle_std=_rnd(0, 100),
    )


def _profile_portscan() -> dict:
    flow_dur = _rni(1, 10_000)
    fwd_pkts = _rni(1, 3)
    pkt_len  = _rni(40, 80)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=_rni(0, 2),
        pkt_len=pkt_len, flow_bps=_rnd(100, 5000),
        syn=1, ack=0, fin=0, rst=_rni(0, 2), psh=0,
        iat_mean=_rnd(1, 1000), iat_std=_rnd(0, 200),
        init_fwd=_rni(1024, 8192), init_bwd=0,
        act_mean=_rnd(1, 500), act_std=_rnd(0, 50),
        idle_mean=_rnd(0, 100), idle_std=_rnd(0, 20),
    )


def _profile_bruteforce() -> dict:
    flow_dur = _rni(50_000, 500_000)
    fwd_pkts = _rni(10, 80)
    bwd_pkts = _rni(5, 50)
    pkt_len  = _rni(80, 400)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=bwd_pkts,
        pkt_len=pkt_len, flow_bps=_rnd(5000, 80_000),
        syn=_rni(1, 5), ack=_rni(5, 50), fin=_rni(0, 3),
        rst=_rni(0, 5), psh=_rni(5, 30),
        iat_mean=_rnd(5000, 100_000), iat_std=_rnd(500, 20_000),
        init_fwd=_rni(4096, 32768), init_bwd=_rni(4096, 32768),
        act_mean=_rnd(10_000, 200_000), act_std=_rnd(1000, 20_000),
        idle_mean=_rnd(50_000, 500_000), idle_std=_rnd(5000, 50_000),
    )


def _profile_infiltration() -> dict:
    """Slow, stealthy — long duration, moderate packet counts, normal-looking sizes."""
    flow_dur = _rni(500_000, 10_000_000)
    fwd_pkts = _rni(20, 150)
    bwd_pkts = _rni(15, 120)
    pkt_len  = _rni(200, 1400)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=bwd_pkts,
        pkt_len=pkt_len, flow_bps=_rnd(1000, 30_000),
        syn=1, ack=_rni(10, 80), fin=1, rst=_rni(0, 3), psh=_rni(5, 40),
        iat_mean=_rnd(100_000, 2_000_000), iat_std=_rnd(10_000, 500_000),
        init_fwd=_rni(16384, 65535), init_bwd=_rni(16384, 65535),
        act_mean=_rnd(200_000, 3_000_000), act_std=_rnd(20_000, 300_000),
        idle_mean=_rnd(1_000_000, 10_000_000), idle_std=_rnd(100_000, 1_000_000),
    )


def _profile_heartbleed() -> dict:
    """Short flows, TLS port 443, low packet count with oversized heartbeat response."""
    flow_dur = _rni(500, 50_000)
    fwd_pkts = _rni(3, 15)
    bwd_pkts = _rni(2, 10)
    pkt_len  = _rni(50, 200)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=bwd_pkts,
        pkt_len=pkt_len, flow_bps=_rnd(500, 10_000),
        syn=1, ack=_rni(2, 10), fin=0, rst=0, psh=_rni(2, 8),
        iat_mean=_rnd(1000, 50_000), iat_std=_rnd(100, 10_000),
        init_fwd=_rni(256, 4096), init_bwd=_rni(256, 4096),
        act_mean=_rnd(500, 10_000), act_std=_rnd(50, 1000),
        idle_mean=_rnd(100, 5000), idle_std=_rnd(10, 500),
    )


def _profile_benign() -> dict:
    flow_dur = _rni(100_000, 5_000_000)
    fwd_pkts = _rni(2, 15)
    bwd_pkts = _rni(2, 15)
    pkt_len  = _rni(100, 1400)
    return _build_features(
        flow_dur=flow_dur, fwd_pkts=fwd_pkts, bwd_pkts=bwd_pkts,
        pkt_len=pkt_len, flow_bps=_rnd(500, 30_000),
        syn=1, ack=1, fin=1, rst=0, psh=1,
        iat_mean=_rnd(5000, 500_000), iat_std=_rnd(500, 50_000),
        init_fwd=_rni(8192, 65535), init_bwd=_rni(8192, 65535),
        act_mean=_rnd(50_000, 500_000), act_std=_rnd(5000, 50_000),
        idle_mean=_rnd(100_000, 1_000_000), idle_std=_rnd(10_000, 100_000),
    )


# Map profile builders to attack type names (used by ML model)
_ATTACK_PROFILES = {
    "DoS":         (_profile_dos,         80),
    "DDoS":        (_profile_ddos,        443),
    "PortScan":    (_profile_portscan,    None),   # random port
    "BruteForce":  (_profile_bruteforce,  None),   # 22/3389/21
    "Infiltration":(_profile_infiltration,443),
    "Heartbleed":  (_profile_heartbleed,  443),
}


def simulate_network_flow(malicious_probability=0.35):
    """Create and analyse a network flow with all 56 CICIDS features."""
    is_attack = random.random() < malicious_probability

    src_ip = random.choice(MALICIOUS_IPS if is_attack else INTERNAL_IPS)
    dst_ip = random.choice(INTERNAL_IPS)

    if is_attack:
        attack_name = random.choice(list(_ATTACK_PROFILES.keys()))
        profile_fn, fixed_port = _ATTACK_PROFILES[attack_name]
        features = profile_fn()

        if fixed_port is None:
            if attack_name == "BruteForce":
                dst_port = random.choice([22, 3389, 21])
            else:
                dst_port = random.randint(1, 1024)
        else:
            dst_port = fixed_port
    else:
        features = _profile_benign()
        dst_port = random.choice([80, 443, 8080])

    payload = {
        "src_ip":   src_ip,
        "dst_ip":   dst_ip,
        "src_port": random.randint(1024, 65535),
        "dst_port": dst_port,
        "protocol": random.choice(["TCP", "UDP"]),
        "features": features,
    }

    try:
        r = requests.post(f"{API_BASE}/analyse/network", json=payload, headers=_SERVICE_HEADERS, timeout=10)
        result = r.json()
        attack = result.get("attack_type", "?")
        if attack != "BENIGN":
            logger.info(
                f"🚨 {attack} [{result.get('severity')}] from {src_ip} "
                f"({result.get('confidence', 0):.0%})"
            )
        return result
    except Exception as e:
        logger.error(f"Network simulation failed: {e}")
        return None


def simulate_user_event(suspicious_probability=0.25):
    """Create and analyse a user behaviour event."""
    user = random.choice(USERS)
    is_suspicious = random.random() < suspicious_probability
    now = datetime.now()

    if is_suspicious:
        scenario = random.choice([
            # Off-hours access
            {**user, "event_type": "LOGIN",
             "timestamp": now.replace(hour=2, minute=30).isoformat(),
             "source_system": "VPN",
             "resource": "/finance/payroll.xlsx"},
            # Mass download
            {**user, "event_type": "DOWNLOAD",
             "timestamp": now.isoformat(),
             "bytes_transferred": random.randint(500_000_000, 2_000_000_000),
             "source_system": "FileShare",
             "resource": "/hr/employee-records/"},
            # Failed logins
            {**user, "event_type": "FAILED_LOGIN",
             "timestamp": now.isoformat(),
             "failed_attempts": random.randint(8, 20),
             "source_system": "AD",
             "resource": "Active Directory"},
            # Sensitive access
            {**user, "event_type": "FILE_ACCESS",
             "timestamp": now.isoformat(),
             "accessed_classification": "CONFIDENTIAL",
             "resource": "/it/passwords.kdbx",
             "source_system": "FileShare"},
        ])
    else:
        scenario = {
            **user, "event_type": random.choice(["LOGIN", "FILE_ACCESS"]),
            "timestamp": now.replace(
                hour=random.randint(9, 17), minute=random.randint(0, 59)
            ).isoformat(),
            "source_system": random.choice(["AD", "FileShare", "Email"]),
            "resource": "/public/reports/",
            "bytes_transferred": random.randint(0, 10_000_000),
        }

    try:
        r = requests.post(f"{API_BASE}/analyse/insider", json=scenario, headers=_SERVICE_HEADERS, timeout=10)
        result = r.json()
        if result.get("detected"):
            logger.warning(
                f"👤 Insider: {scenario['username']} — "
                f"{result.get('event_type')} [{result.get('severity')}] "
                f"risk={result.get('risk_score', 0):.0%}"
            )
        return result
    except Exception as e:
        logger.error(f"Insider simulation failed: {e}")
        return None


def run(network_interval=2, insider_interval=8, stop_event=None):
    """
    Continuously simulate traffic.
    network_interval: seconds between network flow simulations
    insider_interval: seconds between user event simulations
    """
    logger.info("🚀 Traffic simulator started")
    logger.info(f"   Network events every {network_interval}s")
    logger.info(f"   Insider events every {insider_interval}s")
    logger.info("   Press Ctrl+C to stop (or wait for dashboard signal)\n")

    insider_counter = 0
    while not (stop_event and stop_event.is_set()):
        simulate_network_flow()
        insider_counter += network_interval
        if insider_counter >= insider_interval:
            simulate_user_event()
            insider_counter = 0
        time.sleep(network_interval)
    logger.info("Simulator stopped.")


if __name__ == "__main__":
    run()
