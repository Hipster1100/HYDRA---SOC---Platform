"""
Syslog UDP Blaster
==================
Fires fake pfSense or Linux Auth logs at the SOC Syslog Daemon.
Used to easily demonstrate Phase 2 Multi-Source capabilities.
"""
import socket
import time
import random
import argparse

SYSLOG_IP = "127.0.0.1"
SYSLOG_PORT = 10514

def send_syslog(message: str):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # The syslog protocol traditionally prefixes the payload with priority flags
    # E.g. <134> is Local0 / Info
    payload = f"<134>{message}".encode('utf-8')
    sock.sendto(payload, (SYSLOG_IP, SYSLOG_PORT))
    print(f"[BLAST] Sent: {message[:75]}...")

def blast_pfsense_denies(count=5):
    demo_ips = ["14.161.42.1", "185.10.22.4", "45.100.99.2", "203.20.10.155"]
    for i in range(count):
        ip = random.choice(demo_ips)
        port = random.choice([22, 443, 3389, 8080])
        # A rough pfSense filterlog mock string with correct IP / Port indices
        log = f"Oct 21 21:05:{i:02d} filterlog[56758]: 5,16777216,,1000000103,igb1,match,block,in,4,0x0,,120,41011,0,DF,6,tcp,40,{ip},10.0.0.1,{random.randint(1024,65535)},{port},0,S,12345678,,"
        send_syslog(log)
        time.sleep(0.5)

def blast_ssh_failures(count=5):
    for i in range(count):
        log = f"Oct 21 22:15:{i:02d} ubuntu sshd[1234]: Failed password for root from 185.10.22.4 port {random.randint(50000, 65000)} ssh2"
        send_syslog(log)
        time.sleep(0.5)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Test UDP Syslog Ingestion")
    parser.add_argument("--type", choices=['pfsense', 'auth'], default='pfsense')
    parser.add_argument("--count", type=int, default=5)
    args = parser.parse_args()
    
    print(f"Blasting {args.count} {args.type} logs to udp://{SYSLOG_IP}:{SYSLOG_PORT}...")
    if args.type == 'pfsense':
        blast_pfsense_denies(args.count)
    elif args.type == 'auth':
        blast_ssh_failures(args.count)
