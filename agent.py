"""
SOC Endpoint Agent
==================
Lightweight agent that runs on any machine in your startup.
Collects Windows Event Logs (or demo events) every 30 seconds
and ships them to your SOC platform automatically.

Install (one-line):
    pip install requests pywin32
    python agent.py --server http://localhost:5005 --key <api_key> --install

Demo/dev run (no Windows service):
    python agent.py --server http://localhost:5005 --key demo-key-123
"""
import os
import sys
import json
import time
import socket
import hashlib
import argparse
import platform
import requests
from datetime import datetime, timedelta
from pathlib import Path
import threading
from queue import Queue

# ── Config ────────────────────────────────────────────────────────────────────
DEFAULT_SERVER   = "http://localhost:5005"
DEFAULT_INTERVAL = 30  # seconds
STATE_FILE       = Path(__file__).parent / ".agent_state.json"
MACHINE_ID       = hashlib.md5(socket.gethostname().encode()).hexdigest()[:12]

# ── Windows Security Event IDs to monitor ────────────────────────────────────
SECURITY_EVENT_IDS = {
    4624: "Successful logon",
    4625: "Failed logon",
    4648: "Logon with explicit credentials",
    4688: "Process creation",
    4720: "User account created",
    4728: "User added to security group",
}

SYSTEM_EVENT_IDS = {
    7045: "New service installed",
    7036: "Service state change",
}

# ── Protected Folders for FIM ────────────────────────────────────────────────
PROTECTED_PATHS = [
    str(Path.home() / "Desktop" / "SOC_Protected_Data"),
    str(Path.home() / "Documents" / "SOC_Protected_Data")
]
# Ensure they exist for demo
for p in PROTECTED_PATHS:
    os.makedirs(p, exist_ok=True)


# ── State persistence ─────────────────────────────────────────────────────────

def load_state() -> dict:
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"last_run": None, "api_key": None, "server_url": DEFAULT_SERVER}


def save_state(state: dict):
    STATE_FILE.write_text(json.dumps(state, indent=2, default=str))


# ── Event collection ──────────────────────────────────────────────────────────

def get_windows_events(last_run_ts: str = None, real_only: bool = False) -> list:
    """Read new Windows Event Log entries since last_run_ts."""
    events = []
    try:
        import win32evtlog  # noqa: F401
        cutoff = datetime.now() - timedelta(seconds=DEFAULT_INTERVAL + 5)
        if last_run_ts:
            try:
                cutoff = datetime.fromisoformat(last_run_ts)
            except Exception:
                pass

        for log_name, ids in [("Security", SECURITY_EVENT_IDS), ("System", SYSTEM_EVENT_IDS)]:
            try:
                h = win32evtlog.OpenEventLog(None, log_name)
                flags = (win32evtlog.EVENTLOG_BACKWARDS_READ |
                         win32evtlog.EVENTLOG_SEQUENTIAL_READ)
                records = win32evtlog.ReadEventLog(h, flags, 0)
                while records:
                    for r in records:
                        event_id = r.EventID & 0xFFFF
                        if event_id not in ids:
                            continue
                        ts = datetime(*r.TimeGenerated.timetuple()[:6])
                        if ts < cutoff:
                            break
                        events.append({
                            "event_id":   event_id,
                            "event_name": ids[event_id],
                            "log":        log_name,
                            "timestamp":  ts.isoformat(),
                            "source":     r.SourceName,
                            "data":       str(r.StringInserts)[:500] if r.StringInserts else "",
                        })
                    records = win32evtlog.ReadEventLog(h, flags, 0)
                win32evtlog.CloseEventLog(h)
            except Exception:
                pass

    except ImportError:
        # pywin32 not installed — cannot read Windows events.
        return []

    return events


# ── Anomaly detection ─────────────────────────────────────────────────────────

def compute_baseline_deviation(events: list) -> list:
    """Detect anomalies: off-hours logins, excessive failures, suspicious processes."""
    anomalies = []
    hour = datetime.now().hour

    failed_logins    = [e for e in events if e["event_id"] == 4625]
    successful_logins = [e for e in events if e["event_id"] == 4624]
    process_creates  = [e for e in events if e["event_id"] == 4688]
    new_accounts     = [e for e in events if e["event_id"] == 4720]
    group_changes    = [e for e in events if e["event_id"] == 4728]

    # Rule: Brute force (≥5 failed logins in one poll)
    if len(failed_logins) >= 5:
        # Try to find the common user being targeted
        users = [e.get("data", "").split(" / ")[0] for e in failed_logins]
        target_user = max(set(users), key=users.count) if users else "unknown"
        
        anomalies.append({
            "type":        "REPEATED_FAILED_LOGIN",
            "severity":    "HIGH" if len(failed_logins) >= 10 else "MEDIUM",
            "count":       len(failed_logins),
            "target_user": target_user,
            "description": f"Brute force: {len(failed_logins)} failed attempts targeting user '{target_user}'",
            "forensics": {
                "source_host": socket.gethostname(),
                "targeted_user": target_user,
                "event_ids": [4625],
                "intensity": "High" if len(failed_logins) >= 10 else "Moderate"
            }
        })

    # Rule: Off-hours access (before 07:00 or after 21:00)
    if (hour < 7 or hour > 21) and successful_logins:
        anomalies.append({
            "type":        "OFF_HOURS_LOGIN",
            "severity":    "MEDIUM",
            "count":       len(successful_logins),
            "description": f"Successful login at {hour:02d}:xx outside business hours",
        })

    # Rule: Suspicious process creation
    SUSPICIOUS = ["mimikatz", "psexec", "wscript", "cscript", "mshta", "rundll32",
                  "regsvr32", "certutil", "bitsadmin", "powershell -enc", "powershell -e "]
    for e in process_creates:
        data_lower = (e.get("data") or "").lower()
        for proc in SUSPICIOUS:
            if proc in data_lower:
                anomalies.append({
                    "type":        "SUSPICIOUS_PROCESS",
                    "severity":    "HIGH",
                    "process":     proc,
                    "description": f"Suspicious process creation: {proc}",
                })
                break

    # Rule: New account created
    if new_accounts:
        anomalies.append({
            "type":        "NEW_ACCOUNT_CREATED",
            "severity":    "MEDIUM",
            "count":       len(new_accounts),
            "description": f"{len(new_accounts)} new user account(s) created",
        })

    # Rule: Security group modification
    if group_changes:
        anomalies.append({
            "type":        "GROUP_MEMBERSHIP_CHANGE",
            "severity":    "HIGH",
            "count":       len(group_changes),
            "description": f"Security group membership changed ({len(group_changes)} events)",
        })

    # Rule: File Integrity Violations (FIM)
    while not FIM_QUEUE.empty():
        event = FIM_QUEUE.get()
        anomalies.append({
            "type":        "FILE_INTEGRITY_VIOLATION",
            "severity":    "HIGH" if event['action'] in ['deleted', 'modified'] else "MEDIUM",
            "description": f"FIM ALERT: File {event['action']} - {event['file']}",
            "details":     event
        })

    return anomalies


# ── FIM Watcher ──────────────────────────────────────────────────────────────

FIM_QUEUE = Queue()

class FIMHandler:
    def on_modified(self, event):
        if not event.is_directory:
            FIM_QUEUE.put({"action": "modified", "file": event.src_path, "ts": datetime.now().isoformat()})
    def on_created(self, event):
        if not event.is_directory:
            FIM_QUEUE.put({"action": "created", "file": event.src_path, "ts": datetime.now().isoformat()})
    def on_deleted(self, event):
        if not event.is_directory:
            FIM_QUEUE.put({"action": "deleted", "file": event.src_path, "ts": datetime.now().isoformat()})
    def on_moved(self, event):
        if not event.is_directory:
            FIM_QUEUE.put({"action": "moved", "file": event.src_path, "to": event.dest_path, "ts": datetime.now().isoformat()})

def start_fim_watcher():
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        
        class Watcher(FileSystemEventHandler):
            def __init__(self, handler): self.handler = handler
            def on_modified(self, e): self.handler.on_modified(e)
            def on_created(self, e): self.handler.on_created(e)
            def on_deleted(self, e): self.handler.on_deleted(e)
            def on_moved(self, e): self.handler.on_moved(e)

        handler = FIMHandler()
        observer = Observer()
        for path in PROTECTED_PATHS:
            if os.path.exists(path):
                observer.schedule(Watcher(handler), path, recursive=True)
                print(f"[agent] FIM: Monitoring {path}")
        
        observer.start()
    except ImportError:
        print("[agent] FIM: watchdog not installed, skipping file monitoring.")
    except Exception as e:
        print(f"[agent] FIM error: {e}")


# ── Platform communication ────────────────────────────────────────────────────

def register_machine(server_url: str, api_key: str) -> bool:
    """Register this machine with the SOC platform."""
    payload = {
        "machine_id": MACHINE_ID,
        "hostname":   socket.gethostname(),
        "os":         platform.system() + " " + platform.release(),
        "ip_address": _get_local_ip(),
        "api_key":    api_key,
    }
    try:
        r = requests.post(
            f"{server_url}/api/machines/register",
            json=payload, timeout=10,
            headers={"X-Agent-Key": api_key}
        )
        if r.status_code == 200:
            print(f"[agent] Registered with SOC platform at {server_url}")
            return True
        else:
            print(f"[agent] Registration returned {r.status_code}: {r.text[:200]}")
            return False
    except Exception as e:
        print(f"[agent] Registration failed: {e}")
        return False


def ship_to_platform(events: list, anomalies: list, server_url: str, api_key: str) -> dict:
    """POST collected events and anomalies and retrieve containment telemetry."""
    payload = {
        "machine_id":  MACHINE_ID,
        "hostname":    socket.gethostname(),
        "os":          platform.system() + " " + platform.release(),
        "ip_address":  _get_local_ip(),
        "api_key":     api_key,
        "timestamp":   datetime.now().isoformat(),
        "events":      events,
        "anomalies":   anomalies,
        "event_count": len(events),
    }
    try:
        r = requests.post(
            f"{server_url}/api/ingest/agent",
            json=payload, timeout=10,
            headers={"X-Agent-Key": api_key}
        )
        if r.status_code == 200:
            return r.json()
        return None
    except Exception as e:
        print(f"[agent] Ship failed: {e}")
        return None

def enforce_containment(payload: dict):
    if not payload:
        return
        
    import subprocess
    
    status = payload.get("machine_status", "ACTIVE")
    if status == "ISOLATED":
        print("[!][CONTAINMENT] Platform ordered host isolation! Disabling all active network adapters...")
        try:
            # Genuinely disables the primary network interface (Requires Admin)
            # CAUTION: Running this on reality will drop your internet connection until you type:
            # netsh interface set interface "Ethernet" admin=enable
            subprocess.run('netsh interface set interface "Ethernet" admin=disable', shell=True)
            subprocess.run('netsh interface set interface "Wi-Fi" admin=disable', shell=True)
        except Exception as e:
            print(f"  [Error] Failed to isolate adapter: {e}")
        
    blocked_ips = payload.get("global_blocked_ips", [])
    if blocked_ips:
        for ip in blocked_ips:
            rule_name = f"SOC_BLOCK_{ip}"
            
            # Check if rule already exists to prevent spamming
            check = subprocess.run(f'netsh advfirewall firewall show rule name="{rule_name}"', shell=True, capture_output=True)
            if b"No rules match" in check.stdout or check.returncode != 0:
                print(f"[*][CONTAINMENT] Enforcing real Firewall Block against IP: {ip}")
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}'
                subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL)
                
                cmd_out = f'netsh advfirewall firewall add rule name="{rule_name}_OUT" dir=out action=block remoteip={ip}'
                subprocess.run(cmd_out, shell=True, stdout=subprocess.DEVNULL)



def _get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ── Windows Service registration ──────────────────────────────────────────────

def install_as_service(server_url: str, api_key: str):
    """Register as a Windows service (requires pywin32 + admin privileges)."""
    try:
        import win32serviceutil  # noqa: F401
        state = {"api_key": api_key, "server_url": server_url, "last_run": None}
        save_state(state)
        print(f"[agent] Config saved to {STATE_FILE}")
        print("[agent] To register as service, run as admin:")
        print(f"[agent]   sc create SOCAgent binpath= \"python {Path(__file__).resolve()} --server {server_url} --key {api_key}\"")
        print("[agent]   sc start SOCAgent")
        print(f"\n[agent] To test immediately: python agent.py --server {server_url} --key {api_key}")
    except ImportError:
        print("[agent] pywin32 not installed. Run: pip install pywin32")
        print("[agent] Starting in foreground mode...")
        main_loop(server_url, api_key, DEFAULT_INTERVAL)


# ── Main loop ─────────────────────────────────────────────────────────────────

def main_loop(server_url: str, api_key: str, interval: int, real_only: bool = False):
    """Main polling loop — collects and ships every `interval` seconds."""
    print("=" * 55)
    print("   SOC Endpoint Agent — Starting")
    if real_only:
        print("   MODE: REAL-ONLY (Demo events disabled)")
    print("=" * 55)
    print(f"  Machine ID : {MACHINE_ID}")
    print(f"  Hostname   : {socket.gethostname()}")
    print(f"  OS         : {platform.system()} {platform.release()}")
    print(f"  IP         : {_get_local_ip()}")
    print(f"  Server     : {server_url}")
    print(f"  Interval   : {interval}s")
    print(f"  FIM Paths  : {', '.join(PROTECTED_PATHS)}")
    print("=" * 55)

    # Start FIM Thread
    fim_thread = threading.Thread(target=start_fim_watcher, daemon=True)
    fim_thread.start()

    # Initial registration
    registered = register_machine(server_url, api_key)
    if not registered:
        print("[agent] WARNING: Could not register. Will retry on next ship.")

    state = load_state()
    state["api_key"]    = api_key
    state["server_url"] = server_url

    while True:
        try:
            events    = get_windows_events(state.get("last_run"), real_only=real_only)
            anomalies = compute_baseline_deviation(events)

            payload_response = ship_to_platform(events, anomalies, server_url, api_key)
            status_char = "✓" if payload_response else "✗ (will retry)"
            print(
                f"[agent] {datetime.now().strftime('%H:%M:%S')} "
                f"{status_char} | events={len(events)} anomalies={len(anomalies)}"
            )
            
            if payload_response:
                enforce_containment(payload_response)

            state["last_run"] = datetime.now().isoformat()
            save_state(state)

        except KeyboardInterrupt:
            print("\n[agent] Stopped by user.")
            break
        except Exception as e:
            print(f"[agent] Error: {e}")

        time.sleep(interval)


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="SOC Endpoint Agent — ships Windows Event Logs to your SOC platform"
    )
    parser.add_argument("--server",   default=DEFAULT_SERVER,   help="SOC platform base URL")
    parser.add_argument("--key",      default="demo-key-123",    help="Machine API key")
    parser.add_argument("--interval", default=DEFAULT_INTERVAL,  type=int, help="Poll interval (seconds)")
    parser.add_argument("--install",  action="store_true",       help="Install as Windows service")
    parser.add_argument("--real-only", action="store_true",      help="Disable all simulated/demo events")
    args = parser.parse_args()

    if args.install:
        install_as_service(args.server, args.key)
    else:
        main_loop(args.server, args.key, args.interval, args.real_only)
