"""
DNS Analytics Engine
====================
Phase 2 Log Ingestion Pipeline
Parses DNS query logs (e.g. from BIND9, Pi-Hole, or Windows DNS) and
detects anomalous patterns like DNS tunneling or DGA (Domain Generation Algorithms).
"""
import re
import math
import collections
import time
import requests
from datetime import datetime
from loguru import logger
import os

def _api_base():
    port = os.getenv("FLASK_PORT", "5006")
    return f"http://127.0.0.1:{port}/api"
_SERVICE_HEADERS = {"X-Service-Key": os.getenv("SERVICE_API_KEY", "soc-internal-service-key")}

class DNSAnalyser:
    def __init__(self):
        # Keeps track of query counts for beaconing detection
        self.query_history = collections.defaultdict(list)
        
    def _shannon_entropy(self, data: str) -> float:
        """Calculate Shannon entropy to detect random-looking DGA domains."""
        if not data:
            return 0
        entropy = 0
        for x in set(data):
            p_x = float(data.count(x)) / len(data)
            entropy += - p_x * math.log2(p_x)
        return entropy

    def _consonant_ratio(self, domain: str) -> float:
        """High consonant ratio often indicates a DGA domain."""
        consonants = set("bcdfghjklmnpqrstvwxyz")
        domain = domain.lower()
        c_count = sum(1 for char in domain if char in consonants)
        return c_count / max(1, len(domain))

    def analyze_domain(self, domain: str, src_ip: str) -> dict:
        """Run heuristics on a queried domain."""
        anomaly = None
        severity = "LOW"
        attack_type = "ANOMALY"

        # Remove TLD for entropy calculation (e.g., example.com -> example)
        parts = domain.split('.')
        base_domain = parts[0] if len(parts) > 1 else domain

        entropy = self._shannon_entropy(base_domain)
        c_ratio = self._consonant_ratio(base_domain)

        # 1. DNS Tunneling Detection (Long, high-entropy subdomains)
        if len(base_domain) > 30 and entropy > 4.0:
            anomaly = "DNS Tunneling (Data Exfiltration)"
            severity = "CRITICAL"
            attack_type = "Infiltration"

        # 2. DGA Detection (High entropy, high consonant ratio)
        elif entropy > 3.8 and c_ratio > 0.75:
            anomaly = "Domain Generation Algorithm (DGA) Detected"
            severity = "HIGH"
            attack_type = "Botnet"

        # 3. C2 Beaconing (Rapid repeated requests for same suspicious domain)
        key = f"{src_ip}:{domain}"
        now = time.time()
        
        # Clean history older than 5 mins
        self.query_history[key] = [t for t in self.query_history[key] if now - t < 300]
        self.query_history[key].append(now)

        if len(self.query_history[key]) > 15:
            if not anomaly: # Don't overwrite higher severity DGA
                anomaly = f"C2 Beaconing Pattern (15+ queries in 5m to {domain})"
                severity = "HIGH"
                attack_type = "Botnet"

        if anomaly:
            return {
                "detected": True,
                "anomaly": anomaly,
                "severity": severity,
                "attack_type": attack_type,
                "entropy": round(entropy, 2)
            }
        
        return {"detected": False}

    def process_log_line(self, log_line: str):
        """Parse standard DNS log formats e.g. BIND9"""
        # Simplistic regex for BIND query format: 
        # client 192.168.1.100#5353: query: malicious-domain.com IN A
        match = re.search(r"client\s+([0-9\.]+).*query:\s+([^\s]+)", log_line)
        if match:
            src_ip = match.group(1)
            domain = match.group(2)
            
            result = self.analyze_domain(domain, src_ip)
            
            if result["detected"]:
                self._alert_pipeline(src_ip, domain, result)

    def _alert_pipeline(self, src_ip: str, domain: str, result: dict):
        """Send the detected threat to the main SOC API."""
        payload = {
            "src_ip": src_ip,
            "dst_ip": "8.8.8.8", # Assume external DNS resolution
            "src_port": 5353,
            "dst_port": 53,
            "protocol": "UDP",
            "log_type": "dns_query",
            "domain_queried": domain,
            "attack_type": result["attack_type"],
            "severity": result["severity"],
            "narrative": f"DNS Anomaly Detected: {result['anomaly']}. Calculated Shannon Entropy: {result['entropy']}."
        }
        
        try:
            r = requests.post(f"{_api_base()}/ingest/dns", json=payload, headers=_SERVICE_HEADERS, timeout=3)
            if r.status_code == 200:
                logger.warning(f"🚨 DNS Threat routed to SOC: {src_ip} -> {domain} ({result['anomaly']})")
        except Exception as e:
            logger.debug(f"Failed to route DNS threat: {e}")

import socket
import threading

class DNSReceiver(threading.Thread):
    def __init__(self, port=10053):
        super().__init__(name="DNSReceiver", daemon=True)
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", self.port))
        self.analyzer = DNSAnalyser()
        
    def _parse_dns_wire(self, data: bytes) -> str:
        """Parse raw DNS wire-format packet and return the queried domain name."""
        try:
            # DNS header is 12 bytes, then question section follows
            if len(data) < 12:
                return ""
            qdcount = (data[4] << 8) | data[5]  # Number of questions
            if qdcount == 0:
                return ""
            idx = 12  # Start of question section
            labels = []
            while idx < len(data):
                length = data[idx]
                if length == 0:  # End of domain name
                    break
                if length >= 192:  # Pointer (compressed) - skip for simplicity
                    break
                idx += 1
                if idx + length > len(data):
                    break
                labels.append(data[idx:idx + length].decode('ascii', errors='ignore'))
                idx += length
            return '.'.join(labels)
        except Exception:
            return ""

    def run(self):
        logger.info(f"🌐 DNS Analyser daemon listening on UDP {self.port}...")
        while True:
            try:
                data, addr = self.sock.recvfrom(4096)
                src_ip = addr[0]
                # Try raw DNS wire-format first (real nslookup/dig queries)
                domain = self._parse_dns_wire(data)
                if domain and len(domain) > 3:
                    logger.debug(f"[DNS] Raw query from {src_ip}: {domain}")
                    result = self.analyzer.analyze_domain(domain, src_ip)
                    if result.get("detected"):
                        self.analyzer._alert_pipeline(src_ip, domain, result)
                else:
                    # Fallback: treat as text log line (BIND9 format)
                    log_line = data.decode('utf-8', errors='ignore').strip()
                    if log_line:
                        self.analyzer.process_log_line(log_line)
            except Exception as e:
                logger.error(f"DNS receiver exception: {e}")
                time.sleep(1)

def start_daemon():
    receiver = DNSReceiver(port=10053)
    receiver.start()
    return receiver

# Example standalone use
if __name__ == "__main__":
    analyzer = DNSAnalyser()
    logger.info("DNS Analyser Engine Started. Testing heuristics...")
    
    # Test DGA
    analyzer.process_log_line("client 192.168.1.50#1234: query: xqkzqjvpwkz.com IN A")
    # Test Tunneling
    analyzer.process_log_line("client 10.0.0.9#5432: query: b3a4f21cd98e72.secret-data-exfil.com IN A")
