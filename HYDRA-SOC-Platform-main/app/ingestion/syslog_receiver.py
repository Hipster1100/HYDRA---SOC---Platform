"""
Syslog UDP Ingestion Pipeline
=============================
Binds to a UDP port to consume physical firewall and router logs.
Parses RFC3164 / pfSense filterlog strings and routes them to the ML pipeline.
"""
import time
import socket
import threading
import traceback
import re
import os
import requests
from loguru import logger

# By default, use 10514 to avoid requiring Admin/root privileges for port 514
SYSLOG_PORT = 10514
def _api_base():
    port = os.getenv("FLASK_PORT", "5006")
    return f"http://127.0.0.1:{port}/api"

# Internal service key — must match SERVICE_API_KEY in .env / auth.py default
_SERVICE_HEADERS = {"X-Service-Key": os.getenv("SERVICE_API_KEY", "soc-internal-service-key")}

class SyslogReceiver(threading.Thread):
    def __init__(self, port=SYSLOG_PORT):
        super().__init__(name="SyslogReceiver", daemon=True)
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Bind to all interfaces
        self.sock.bind(("0.0.0.0", self.port))
        
    def run(self):
        logger.info(f"🎧 Syslog Receiver daemon listening on UDP {self.port}...")
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
                log_line = data.decode('utf-8', errors='ignore').strip()
                self._process_log(log_line, addr[0])
            except Exception as e:
                logger.error(f"Syslog receiver exception: {e}")
                time.sleep(1)
                
    def _process_log(self, log_line: str, source_ip: str):
        """Regex parse standard log formats into a structured event."""
        # pfSense Filterlog Example:
        # <134>Oct 21 21:05:02 filterlog[56758]: 5,16777216,,1000000103,igb1,match,block,in,4,0x0,,120,41011,0,DF,6,tcp,40,185.220.101.42,10.0.0.5,5142,443,0,S...
        
        parsed = {}
        
        # Heuristic 1: pfSense CSV format block
        if "filterlog" in log_line or "firewall" in log_line.lower():
            # Quick split approximation for pfSense
            parts = log_line.split(',')
            if len(parts) >= 20: 
                # Very rough mapping for standard pfSense ipv4 TCP/UDP
                parsed = {
                    "src_ip": parts[18],
                    "dst_ip": parts[19],
                    "src_port": parts[20] if parts[20].isdigit() else "0",
                    "dst_port": parts[21] if parts[21].isdigit() else "0",
                    "protocol": parts[16].upper() if len(parts) > 16 else "TCP",
                }
                
        # Heuristic 2: Linux Auth.log / SSH Failed Brute Force
        elif "sshd" in log_line and "Failed password" in log_line:
            ip_match = re.search(r"from\s+([0-9\.]+)\s+port\s+([0-9]+)", log_line)
            if ip_match:
                parsed = {
                    "src_ip": ip_match.group(1),
                    "dst_ip": "10.0.0.1", # Assume targeted local asset
                    "src_port": ip_match.group(2),
                    "dst_port": "22",
                    "protocol": "TCP"
                }
                
        if parsed and 'src_ip' in parsed:
            # We must spoof the remaining 56 features required by the AI model 
            # based on simple heuristics to let the Random Forest evaluate it.
            self._route_to_pipeline(parsed)

    def _route_to_pipeline(self, flow: dict):
        """Convert standard flow into AI features and HTTP POST to pipeline."""
        from app.utils.simulator import _build_features, _rni, _rnd
        
        # Mock some reasonable feature values based on typical firewall denials or flows
        features = _build_features(
            flow_dur=_rni(100, 5000), fwd_pkts=_rni(1, 5), bwd_pkts=_rni(0, 2),
            pkt_len=_rni(40, 100), flow_bps=_rnd(100, 50000),
            syn=1, ack=0, fin=0, rst=_rni(0, 1), psh=0,
            iat_mean=_rnd(5, 500), iat_std=_rnd(5, 100),
            init_fwd=_rni(0, 512), init_bwd=0,
            act_mean=_rnd(50, 1000), act_std=_rnd(10, 100),
            idle_mean=_rnd(0, 500), idle_std=_rnd(0, 50)
        )
        
        payload = {
            "src_ip": flow.get("src_ip"),
            "dst_ip": flow.get("dst_ip"),
            "src_port": int(flow.get("src_port", 0)),
            "dst_port": int(flow.get("dst_port", 0)),
            "protocol": flow.get("protocol", "TCP"),
            "features": features
        }
        
        try:
            r = requests.post(f"{_api_base()}/analyse/network", json=payload, headers=_SERVICE_HEADERS, timeout=3)
            # Log success
            if r.status_code == 200:
                logger.info(f"✅ Syslog Parsed -> {flow['src_ip']}:{flow['src_port']} routed to AI.")
        except Exception as e:
            logger.debug(f"Syslog routing failed (API down?): {e}")

def start_daemon():
    receiver = SyslogReceiver(port=SYSLOG_PORT)
    receiver.start()
    return receiver
