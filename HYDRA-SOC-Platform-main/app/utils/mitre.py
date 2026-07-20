"""
MITRE ATT&CK Mapping Engine
============================
Maps detected attack types to the MITRE ATT&CK framework.
Used by the industry's leading security organisations (NSA, FBI, CISA).

No external API required — all data is hardcoded from the MITRE knowledge base.
See: https://attack.mitre.org/
"""

# ── MITRE ATT&CK Technique Map ────────────────────────────────────────────────
# Each key matches the attack_type produced by the ML predictor.
MITRE_MAP = {
    "PortScan": {
        "id":       "T1046",
        "name":     "Network Service Discovery",
        "tactic":   "Discovery",
        "tactic_id":"TA0007",
        "actors":   "APT28 (Fancy Bear), Lazarus Group, APT41",
        "precursor": "Likely pre-cursor to lateral movement or targeted exploitation. "
                     "Attacker is mapping your network to identify vulnerable services.",
        "references": "https://attack.mitre.org/techniques/T1046/",
    },
    "DDoS": {
        "id":       "T1498",
        "name":     "Network Denial of Service",
        "tactic":   "Impact",
        "tactic_id":"TA0040",
        "actors":   "Fancy Bear (APT28), Sandworm Team, Killnet",
        "precursor": "May be used as a distraction while a secondary attack proceeds. "
                     "Check all systems for concurrent intrusion attempts.",
        "references": "https://attack.mitre.org/techniques/T1498/",
    },
    "BruteForce": {
        "id":       "T1110",
        "name":     "Brute Force",
        "tactic":   "Credential Access",
        "tactic_id":"TA0006",
        "actors":   "APT33 (Elfin), FIN7, Scattered Spider",
        "precursor": "Successful credential compromise could lead to full account "
                     "takeover and lateral movement. Enforce MFA immediately.",
        "references": "https://attack.mitre.org/techniques/T1110/",
    },
    "Botnet": {
        "id":       "T1071",
        "name":     "Application Layer Protocol (C2)",
        "tactic":   "Command and Control",
        "tactic_id":"TA0011",
        "actors":   "Emotet, TrickBot, QakBot operators",
        "precursor": "Host may already be compromised and receiving commands from "
                     "a remote operator. Isolate immediately and forensicate.",
        "references": "https://attack.mitre.org/techniques/T1071/",
    },
    "WebAttack": {
        "id":       "T1190",
        "name":     "Exploit Public-Facing Application",
        "tactic":   "Initial Access",
        "tactic_id":"TA0001",
        "actors":   "APT41, Sandworm Team, Salt Typhoon",
        "precursor": "Critical — attacker may already have established a foothold "
                     "in the web layer. Audit application logs and check for webshells.",
        "references": "https://attack.mitre.org/techniques/T1190/",
    },
    "Infiltration": {
        "id":       "T1078",
        "name":     "Valid Accounts",
        "tactic":   "Persistence",
        "tactic_id":"TA0003",
        "actors":   "APT29 (Cozy Bear), UNC3944, Scattered Spider",
        "precursor": "Credentials may be compromised or stolen. "
                     "Enforce MFA, rotate credentials, and audit privileged access.",
        "references": "https://attack.mitre.org/techniques/T1078/",
    },
    "DoS": {
        "id":       "T1499",
        "name":     "Endpoint Denial of Service",
        "tactic":   "Impact",
        "tactic_id":"TA0040",
        "actors":   "Lazarus Group, Fancy Bear (APT28)",
        "precursor": "Target service integrity is at risk. "
                     "Enable rate limiting and contact upstream ISP if attack persists.",
        "references": "https://attack.mitre.org/techniques/T1499/",
    },
    "Heartbleed": {
        "id":       "T1190",
        "name":     "Exploit Public-Facing Application (CVE-2014-0160)",
        "tactic":   "Initial Access",
        "tactic_id":"TA0001",
        "actors":   "Various nation-state and criminal actors",
        "precursor": "OpenSSL memory disclosure — private key material and session tokens "
                     "may be exposed. Patch immediately and revoke all certificates.",
        "references": "https://attack.mitre.org/techniques/T1190/",
    },
    "ANOMALY": {
        "id":       "T????",
        "name":     "Zero-Day / Unknown Technique",
        "tactic":   "Unknown",
        "tactic_id":"N/A",
        "actors":   "Unknown threat actor",
        "precursor": "No known signature matched — ML Isolation Forest flagged this as "
                     "anomalous. Full forensic investigation required.",
        "references": "https://attack.mitre.org/",
    },
    "Insider": {
        "id":       "T1074",
        "name":     "Data Staged",
        "tactic":   "Collection",
        "tactic_id":"TA0009",
        "actors":   "Malicious or negligent insider",
        "precursor": "Sensitive data may be staged for exfiltration. "
                     "Correlate with DLP alerts and interview the user.",
        "references": "https://attack.mitre.org/techniques/T1074/",
    },
}

# ── Tactic colour coding (for dashboard badges) ──────────────────────────────
TACTIC_COLORS = {
    "Initial Access":       "#e74c3c",   # red
    "Execution":            "#e67e22",   # orange
    "Persistence":          "#f39c12",   # amber
    "Privilege Escalation": "#d35400",   # dark orange
    "Defense Evasion":      "#8e44ad",   # purple
    "Credential Access":    "#c0392b",   # crimson
    "Discovery":            "#2980b9",   # blue
    "Lateral Movement":     "#1abc9c",   # teal
    "Collection":           "#16a085",   # teal dark
    "Command and Control":  "#9b59b6",   # purple
    "Exfiltration":         "#e91e63",   # pink
    "Impact":               "#ff4444",   # bright red
    "Unknown":              "#7f8c8d",   # grey
}


def get_mitre(attack_type: str) -> dict:
    """
    Return the MITRE ATT&CK entry for a given attack type.
    Returns an empty dict if the attack type is not mapped (e.g. BENIGN).
    """
    return MITRE_MAP.get(attack_type, {})


def get_mitre_badge_color(attack_type: str) -> str:
    """Return a dashboard-friendly colour for the technique's tactic."""
    entry = MITRE_MAP.get(attack_type, {})
    tactic = entry.get("tactic", "Unknown")
    return TACTIC_COLORS.get(tactic, "#7f8c8d")


def format_mitre_short(attack_type: str) -> str:
    """Return a short human-readable label, e.g. 'T1046 · Discovery'."""
    entry = MITRE_MAP.get(attack_type, {})
    if not entry:
        return ""
    return f"{entry['id']} · {entry['tactic']}"



# ── Predictive Attack Path Transitions ───────────────────────────────────────
# Maps a current MITRE technique ID to a list of likely next-step techniques.
# Each entry: { id, name, tactic, probability }
PREDICTIVE_TRANSITIONS: dict[str, list[dict]] = {
    "T1046": [  # PortScan -> Discovery leads to Exploitation / Lateral Movement
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access",    "probability": 0.55},
        {"id": "T1110", "name": "Brute Force",                       "tactic": "Credential Access", "probability": 0.30},
        {"id": "T1078", "name": "Valid Accounts (Lateral)",           "tactic": "Persistence",       "probability": 0.15},
    ],
    "T1190": [  # WebAttack / Heartbleed -> post-exploitation
        {"id": "T1059", "name": "Command & Scripting Interpreter",   "tactic": "Execution",         "probability": 0.45},
        {"id": "T1078", "name": "Valid Accounts",                    "tactic": "Persistence",       "probability": 0.35},
        {"id": "T1074", "name": "Data Staged",                       "tactic": "Collection",        "probability": 0.20},
    ],
    "T1110": [  # BruteForce -> credential success -> persistence
        {"id": "T1078", "name": "Valid Accounts",                    "tactic": "Persistence",       "probability": 0.60},
        {"id": "T1021", "name": "Remote Services (Lateral Movement)","tactic": "Lateral Movement",  "probability": 0.25},
        {"id": "T1074", "name": "Data Staged",                       "tactic": "Collection",        "probability": 0.15},
    ],
    "T1071": [  # Botnet C2 -> exfiltration or destructive
        {"id": "T1041", "name": "Exfiltration Over C2 Channel",      "tactic": "Exfiltration",      "probability": 0.50},
        {"id": "T1499", "name": "Endpoint Denial of Service",        "tactic": "Impact",            "probability": 0.30},
        {"id": "T1074", "name": "Data Staged",                       "tactic": "Collection",        "probability": 0.20},
    ],
    "T1078": [  # Infiltration / Valid Accounts -> collection or impact
        {"id": "T1074", "name": "Data Staged",                       "tactic": "Collection",        "probability": 0.45},
        {"id": "T1021", "name": "Remote Services",                   "tactic": "Lateral Movement",  "probability": 0.35},
        {"id": "T1485", "name": "Data Destruction",                  "tactic": "Impact",            "probability": 0.20},
    ],
    "T1498": [  # DDoS -> may be a smokescreen
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access",    "probability": 0.40},
        {"id": "T1110", "name": "Brute Force (distraction cover)",   "tactic": "Credential Access", "probability": 0.35},
        {"id": "T1499", "name": "Endpoint DoS (escalation)",         "tactic": "Impact",            "probability": 0.25},
    ],
    "T1499": [  # DoS
        {"id": "T1498", "name": "Network Denial of Service (scale up)", "tactic": "Impact",         "probability": 0.60},
        {"id": "T1190", "name": "Exploit during outage window",      "tactic": "Initial Access",    "probability": 0.40},
    ],
    "T1074": [  # Data Staged -> exfiltration
        {"id": "T1041", "name": "Exfiltration Over C2 Channel",      "tactic": "Exfiltration",      "probability": 0.70},
        {"id": "T1567", "name": "Exfiltration Over Web Service",     "tactic": "Exfiltration",      "probability": 0.30},
    ],
}


def enrich_incident(incident: dict) -> dict:
    """
    Add MITRE fields to an incident dict in-place.
    Safe to call even if attack_type has no MITRE mapping.
    """
    attack_type = incident.get("attack_type", "")
    mitre = get_mitre(attack_type)
    incident["mitre_id"]       = mitre.get("id", "")
    incident["mitre_name"]     = mitre.get("name", "")
    incident["mitre_tactic"]   = mitre.get("tactic", "")
    incident["mitre_tactic_id"]= mitre.get("tactic_id", "")
    incident["mitre_actors"]   = mitre.get("actors", "")
    incident["mitre_precursor"]= mitre.get("precursor", "")
    return incident
