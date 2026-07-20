"""
Live Endpoint UBA Agent
=======================
Monitors local Windows system activity (Disk I/O, Processes, Time) 
and sends anomalous events to the internal UBA analysis API.
"""
import os
import time
import psutil
import requests
import threading
from datetime import datetime
from loguru import logger

# Internal service key — must match SERVICE_API_KEY in .env / auth.py default
_SERVICE_HEADERS = {"X-Service-Key": os.getenv("SERVICE_API_KEY", "soc-internal-service-key")}

class LiveUbaAgent:
    def __init__(self, api_url="http://localhost:5005/api/analyse/insider"):
        self.api_url = api_url
        self.stop_event = threading.Event()
        self.username = os.getlogin()
        self.last_io = psutil.disk_io_counters()
        self.last_check_time = time.time()
        
        # Threat thresholds
        self.IO_THRESHOLD_MB_PER_SEC = 50.0  # 50MB/s sustained disk activity is suspicious for exfil
        self.BLACKLISTED_PROCESSES = {
            "nmap.exe", "wireshark.exe", "advanced_ip_scanner.exe", 
            "putty.exe", "vncviewer.exe", "anydesk.exe"
        }

    def start(self):
        """Run the monitoring loop in a background thread."""
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        logger.info(f"Live UBA Agent started for user: {self.username}")

    def stop(self):
        self.stop_event.set()
        if hasattr(self, 'thread'):
            self.thread.join(timeout=2)
        logger.info("Live UBA Agent stopped.")

    def _run(self):
        while not self.stop_event.is_set():
            try:
                self._check_for_anomalies()
            except Exception as e:
                logger.error(f"UBA Agent Error: {e}")
            
            # Sample every 5 seconds
            time.sleep(5)

    def _check_for_anomalies(self):
        current_time = time.time()
        elapsed = current_time - self.last_check_time
        if elapsed <= 0: return

        # 1. Check Disk I/O (Mass Data Exfiltration)
        io = psutil.disk_io_counters()
        read_bytes = io.read_bytes - self.last_io.read_bytes
        write_bytes = io.write_bytes - self.last_io.write_bytes
        total_mb = (read_bytes + write_bytes) / (1024 * 1024)
        mb_per_sec = total_mb / elapsed

        if mb_per_sec > self.IO_THRESHOLD_MB_PER_SEC:
            self._send_event("DATA_TRANSFER", {
                "bytes_transferred": int(read_bytes + write_bytes),
                "resource": "Local Disk I/O",
                "source_system": os.environ.get("COMPUTERNAME", "LocalHost")
            })

        # 2. Check Suspicious Processes (Lateral Movement/Recon)
        for proc in psutil.process_iter(['name']):
            try:
                name = proc.info['name'].lower()
                if name in self.BLACKLISTED_PROCESSES:
                    self._send_event("RESOURCE_ACCESS", {
                        "resource": name,
                        "source_system": "ProcessMonitor",
                        "description": f"Blacklisted tool detected: {name}"
                    })
                    break # Only alert once per cycle
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # 3. Check Off-Hours (Time based)
        # Note: The backend detector handles the baseline calculation, 
        # but we trigger a heartbeat "LOGIN_HEARTBEAT" to force a check
        hour = datetime.now().hour
        if hour < 8 or hour >= 18:
            # We only send one off-hours heartbeat per hour to avoid spam
            if not hasattr(self, 'last_offhours_alert') or (current_time - self.last_offhours_alert > 3600):
                self._send_event("LOGIN", {
                    "resource": "System Session",
                    "source_system": "OS_Scheduler"
                })
                self.last_offhours_alert = current_time

        # Update baseline
        self.last_io = io
        self.last_check_time = current_time

    def _send_event(self, event_type, extra_data):
        payload = {
            "username": self.username,
            "department": "Security Ops",
            "event_type": event_type,
            "timestamp": datetime.now().isoformat(),
            "source_system": "EndpointAgent",
            **extra_data
        }
        try:
            resp = requests.post(self.api_url, json=payload, headers=_SERVICE_HEADERS, timeout=3)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("detected"):
                    logger.warning(f"UBA ALERT: {data.get('description')}")
        except Exception as e:
            logger.error(f"Failed to push UBA event: {e}")

# Global singleton
agent = None

def start_uba_agent():
    global agent
    if agent is None:
        # Determine port from env
        port = os.getenv("FLASK_PORT", "5005")
        agent = LiveUbaAgent(api_url=f"http://localhost:{port}/api/analyse/insider")
        agent.start()

def stop_uba_agent():
    global agent
    if agent:
        agent.stop()
        agent = None
