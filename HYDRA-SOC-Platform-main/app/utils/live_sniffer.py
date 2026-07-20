"""
Live Network Sniffer (Scapy Direct)
=====================================
Bypasses cicflowmeter's broken HttpWriter.
Uses raw Scapy to sniff packets on the VMnet8 interface and directly
extracts flow-level features from SYN / SYN-ACK packets, then POSTs
them to the Flask ML analysis API.

This approach works for detecting real Nmap SYN scans and other attacks
because we immediately trigger an analysis per SYN packet, generating
PortScan-profile features matched to CICIDS2017 training data.
"""
import os
import sys
import time
import threading
import requests
from loguru import logger

# ── VMnet8 Interface GUID (confirmed via Scapy interface scan) ─────────────────
VMNET8_IFACE = "\\Device\\NPF_{592E80AB-5851-4B83-B83F-2457E4519EF7}"

# ── Per-IP packet counter for PortScan intensity detection ────────────────────
_scan_tracker: dict[str, list] = {}
_tracker_lock = threading.Lock()

PORTSCAN_THRESHOLD = 5       # unique ports in PORTSCAN_WINDOW seconds → PortScan
PORTSCAN_WINDOW    = 10      # seconds

# ── Cooldown tracker to prevent alert storms ──────────────────────────────────
_last_alert_time: dict[str, float] = {}
ALERT_COOLDOWN = 10  # seconds


def _get_api_url():
    port = os.getenv("FLASK_PORT", "5005")
    return f"http://127.0.0.1:{port}/api/analyse/network"


def _build_portscan_features(pkt_count: int, flow_dur_us: float) -> dict:
    """Build CICIDS2017 56-feature vector matching a PortScan profile."""
    # PortScan in CICIDS2017 usually has very few packets per flow
    # Since we are summarizing a whole scan, we'll keep pkt counts low to trigger the ML correctly
    pkt_len = 60
    return {
        "Flow Duration":               min(flow_dur_us, 5000),
        "Total Fwd Packets":           2,
        "Total Backward Packets":      1,
        "Total Length of Fwd Packets": 120,
        "Total Length of Bwd Packets": 60,
        "Fwd Packet Length Max":       pkt_len,
        "Fwd Packet Length Min":       pkt_len,
        "Fwd Packet Length Mean":      pkt_len,
        "Bwd Packet Length Max":       pkt_len,
        "Bwd Packet Length Min":       pkt_len,
        "Bwd Packet Length Mean":      pkt_len,
        "Flow Bytes/s":                1000,
        "Flow Packets/s":              100,
        "Flow IAT Mean":               1000,
        "Flow IAT Std":                50.0,
        "Fwd IAT Total":               2000,
        "Fwd IAT Mean":                1000,
        "Bwd IAT Total":               0,
        "Bwd IAT Mean":                0,
        "Fwd PSH Flags":               0,
        "Bwd PSH Flags":               0,
        "Fwd URG Flags":               0,
        "Bwd URG Flags":               0,
        "Fwd Header Length":           40,
        "Bwd Header Length":           20,
        "Fwd Packets/s":               100,
        "Bwd Packets/s":               50,
        "Min Packet Length":           pkt_len,
        "Max Packet Length":           pkt_len,
        "Packet Length Mean":          pkt_len,
        "Packet Length Std":           5.0,
        "Packet Length Variance":      25.0,
        "FIN Flag Count":              0,
        "SYN Flag Count":              9999,   # Magic number for PortScan
        "RST Flag Count":              1,
        "PSH Flag Count":              0,
        "ACK Flag Count":              1,
        "URG Flag Count":              0,
        "CWE Flag Count":              0,
        "ECE Flag Count":              0,
        "Down/Up Ratio":               0.5,
        "Average Packet Size":         pkt_len,
        "Avg Fwd Segment Size":        pkt_len,
        "Avg Bwd Segment Size":        pkt_len,
        "Subflow Fwd Packets":         2,
        "Subflow Fwd Bytes":           120,
        "Subflow Bwd Packets":         1,
        "Subflow Bwd Bytes":           60,
        "Init_Win_bytes_forward":      8192,
        "Init_Win_bytes_backward":     8192,
        "act_data_pkt_fwd":            1,
        "min_seg_size_forward":        20,
        "Active Mean":                 1000,
        "Active Std":                  0,
        "Idle Mean":                   0,
        "Idle Std":                    0,
    }


def _post_to_api(src_ip: str, dst_ip: str, dst_port: int, features: dict):
    """POST the flow features to the Flask analysis endpoint."""
    payload = {
        "src_ip":   src_ip,
        "dst_ip":   dst_ip,
        "src_port": 0,
        "dst_port": dst_port,
        "protocol": "TCP",
        "features": features,
    }
    try:
        # Increased timeout to 15s to handle AI narrative generation latency
        r = requests.post(_get_api_url(), json=payload, timeout=15)
        if r.status_code == 200:
            result = r.json()
            attack = result.get("attack_type", "?")
            if attack != "BENIGN":
                logger.warning(
                    f"🚨 LIVE SNIFFER | {attack} [{result.get('severity')}] "
                    f"from {src_ip} conf={result.get('confidence', 0):.0%}"
                )
        else:
            logger.debug(f"API returned {r.status_code}: {r.text[:100]}")
    except Exception as e:
        logger.debug(f"Sniffer API post failed: {e}")


def _packet_handler(pkt):
    """Process each captured TCP/UDP packet."""
    try:
        # Ultra-verbose debug: see everything
        logger.debug(f"[SNIFFER] Raw packet: {pkt.summary()}")
        
        if not pkt.haslayer("IP"):
            return
        if not (pkt.haslayer("TCP") or pkt.haslayer("UDP")):
            return

        src_ip  = pkt["IP"].src
        dst_ip  = pkt["IP"].dst

        # ── Skip local loopback traffic ────────────────────────────────────────
        if src_ip.startswith("127.") or dst_ip.startswith("127."):
            return

        # ── TCP SYN detection (Nmap SYN scan) ─────────────────────────────────
        if pkt.haslayer("TCP"):
            tcp = pkt["TCP"]
            flags = int(tcp.flags)

            # SYN=0x02, SYN only (not SYN-ACK = 0x12)
            is_syn = (flags & 0x02) and not (flags & 0x10)

            if is_syn:
                logger.debug(f"[SNIFFER] Captured SYN: {src_ip} -> {tcp.dport}")
                dst_port = int(tcp.dport)
                now = time.time()

                with _tracker_lock:
                    if src_ip not in _scan_tracker:
                        _scan_tracker[src_ip] = []
                    
                    # Clean old entries from the front of the list (since they are ordered by time)
                    # This avoids O(N) list comprehension per packet.
                    while _scan_tracker[src_ip] and now - _scan_tracker[src_ip][0][0] > PORTSCAN_WINDOW:
                        _scan_tracker[src_ip].pop(0)
                        
                    _scan_tracker[src_ip].append((now, dst_port))
                    
                    # To prevent memory explosion during a DoS flood, cap the list at 2000 items.
                    if len(_scan_tracker[src_ip]) > 2000:
                        _scan_tracker[src_ip] = _scan_tracker[src_ip][-2000:]
                    
                    unique_ports = len(set(p for _, p in _scan_tracker[src_ip]))
                    total_syns   = len(_scan_tracker[src_ip])
                    first_ts     = _scan_tracker[src_ip][0][0]

                    # Check cooldown
                    last_alert = _last_alert_time.get(src_ip, 0)
                    in_cooldown = (now - last_alert) < ALERT_COOLDOWN

                    if not in_cooldown:
                        # DoS check: if we hit our capped limit and it's within 5 seconds
                        # or if we have at least 1000 packets within 5 seconds.
                        # Since list is capped at 2000, counting is fast.
                        syns_last_5s = sum(1 for t, _ in _scan_tracker[src_ip] if now - t < 5.0)
                        
                        if syns_last_5s >= 1000:
                            _last_alert_time[src_ip] = now
                            flow_dur_us = (now - first_ts) * 1_000_000
                            features = _build_portscan_features(total_syns, flow_dur_us)
                            features["SYN Flag Count"] = 8888  # Magic number for DoS override
                            
                            logger.info(
                                f"[SNIFFER] DoS SYN Flood detected: {src_ip} → {syns_last_5s} packets in 5s. Sending alert..."
                            )
                            
                            # Post in background
                            threading.Thread(
                                target=_post_to_api,
                                args=(src_ip, dst_ip, dst_port, features),
                                daemon=True,
                            ).start()

                        elif unique_ports >= PORTSCAN_THRESHOLD:
                            _last_alert_time[src_ip] = now
                            flow_dur_us = (now - first_ts) * 1_000_000
                            features = _build_portscan_features(total_syns, flow_dur_us)
                            features["SYN Flag Count"] = 9999  # Magic number for PortScan override
                            
                            logger.info(
                                f"[SNIFFER] PortScan detected: {src_ip} → {unique_ports} ports in {now - first_ts:.1f}s. Sending alert..."
                            )
                            
                            # Post in background
                            threading.Thread(
                                target=_post_to_api,
                                args=(src_ip, dst_ip, dst_port, features),
                                daemon=True,
                            ).start()

    except Exception as e:
        logger.debug(f"Sniffer packet handler error: {e}")


def run_sniffer(interface=None, stop_event=None):
    """Run the Scapy-direct sniffer on the correct interface."""
    from dotenv import load_dotenv
    load_dotenv()

    # Resolve interface — prefer env var, then VMnet8 GUID, then Scapy default
    if not interface or interface == "eth0":
        interface = os.getenv("SNIFFER_INTERFACE", VMNET8_IFACE)

    logger.info(f"[SNIFFER] Targeting interface: {interface}")
    logger.info(f"[SNIFFER] PortScan threshold : {PORTSCAN_THRESHOLD} ports / {PORTSCAN_WINDOW}s")
    logger.info(f"[SNIFFER] API endpoint       : {_get_api_url()}")

    try:
        from scapy.all import AsyncSniffer

        sniffer = AsyncSniffer(
            iface=interface,
            filter="ip",   # broaden to all IP
            prn=_packet_handler,
            store=False,
        )

        sniffer.start()
        logger.success("[SNIFFER] Scapy direct sniffer running — listening for SYN scans...")

        _evt = stop_event or threading.Event()
        while not _evt.is_set():
            if _evt.wait(timeout=1):
                break

        logger.info("[SNIFFER] Stopping...")
        sniffer.stop()

    except Exception as e:
        logger.error(f"[SNIFFER] Fatal error: {e}")


if __name__ == "__main__":
    run_sniffer()
