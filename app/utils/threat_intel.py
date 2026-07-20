"""
Threat Intelligence APIs
========================
AbuseIPDB, VirusTotal, IPinfo.io lookups.
Results are cached per-IP to avoid burning free tier limits.
"""
import os
import time
import requests
from functools import lru_cache
from loguru import logger
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY  = os.getenv("ABUSEIPDB_KEY", "")
VIRUSTOTAL_KEY = os.getenv("VIRUSTOTAL_KEY", "")
IPINFO_TOKEN   = os.getenv("IPINFO_TOKEN", "")

TIMEOUT = 5  # seconds per API call


@lru_cache(maxsize=1000)
def lookup_ip(ip: str) -> dict:
    """
    Full threat intelligence lookup for an IP.
    Returns merged dict from all sources.
    Cached so the same IP is only looked up once per session.
    """
    # Skip private / loopback IPs
    if _is_private(ip):
        return _empty_intel(ip, note="Private IP")

    result = {"ip": ip}

    # 1. IPinfo — geolocation
    result.update(_ipinfo(ip))

    # 2. AbuseIPDB — reputation score
    result.update(_abuseipdb(ip))

    # 3. VirusTotal — malware detections
    result.update(_virustotal(ip))

    return result


def _ipinfo(ip: str) -> dict:
    if not IPINFO_TOKEN or IPINFO_TOKEN.startswith("your_"):
        return {"country": "Unknown", "city": "Unknown", "isp": "Unknown",
                "lat": 0.0, "lon": 0.0}
    try:
        r = requests.get(
            f"https://ipinfo.io/{ip}/json",
            params={"token": IPINFO_TOKEN},
            timeout=TIMEOUT,
        )
        d = r.json()
        lat, lon = 0.0, 0.0
        if "loc" in d:
            parts = d["loc"].split(",")
            lat, lon = float(parts[0]), float(parts[1])
        return {
            "country": d.get("country", "Unknown"),
            "city":    d.get("city", "Unknown"),
            "isp":     d.get("org", "Unknown"),
            "lat":     lat,
            "lon":     lon,
        }
    except Exception as e:
        logger.debug(f"IPinfo failed for {ip}: {e}")
        return {"country": "Unknown", "city": "Unknown", "isp": "Unknown",
                "lat": 0.0, "lon": 0.0}


def _abuseipdb(ip: str) -> dict:
    if not ABUSEIPDB_KEY or ABUSEIPDB_KEY.startswith("your_"):
        return {"abuse_score": 0, "total_reports": 0, "last_reported": None}
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=TIMEOUT,
        )
        d = r.json().get("data", {})
        return {
            "abuse_score":   d.get("abuseConfidenceScore", 0),
            "total_reports": d.get("totalReports", 0),
            "last_reported": d.get("lastReportedAt"),
        }
    except Exception as e:
        logger.debug(f"AbuseIPDB failed for {ip}: {e}")
        return {"abuse_score": 0, "total_reports": 0, "last_reported": None}


def _virustotal(ip: str) -> dict:
    if not VIRUSTOTAL_KEY or VIRUSTOTAL_KEY.startswith("your_"):
        return {"vt_positives": 0, "vt_total": 0, "vt_malicious": False}
    try:
        r = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": VIRUSTOTAL_KEY},
            timeout=TIMEOUT,
        )
        stats = r.json().get("data", {}).get("attributes", {}).get(
            "last_analysis_stats", {}
        )
        positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
        return {
            "vt_positives": positives,
            "vt_total":     sum(stats.values()),
            "vt_malicious": positives > 0,
        }
    except Exception as e:
        logger.debug(f"VirusTotal failed for {ip}: {e}")
        return {"vt_positives": 0, "vt_total": 0, "vt_malicious": False}


def _is_private(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _empty_intel(ip: str, note="") -> dict:
    # Presentation Mode: Map local/private IPs to Bengaluru coordinates
    return {
        "ip": ip, "country": "IN", "city": "Bengaluru", "isp": note,
        "lat": 12.9716, "lon": 77.5946, "abuse_score": 0,
        "total_reports": 0, "last_reported": None,
        "vt_positives": 0, "vt_total": 0, "vt_malicious": False,
    }
