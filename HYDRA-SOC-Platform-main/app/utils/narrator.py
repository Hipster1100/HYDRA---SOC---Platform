"""
AI Narrative Generator
======================
Uses Groq (Llama 3) to convert technical incident data into
plain-English security reports that non-experts can understand.
"""
import os
from loguru import logger
from dotenv import load_dotenv

load_dotenv()

client = None


def _get_client():
    global client
    if client is None:
        api_key = os.getenv("GROQ_API_KEY", "")
        if not api_key or api_key.startswith("your_"):
            return None
        try:
            from groq import Groq
            client = Groq(api_key=api_key)
        except Exception as e:
            logger.error(f"Groq init failed: {e}")
            return None
    return client


NETWORK_PROMPT = """You are a senior cybersecurity analyst writing an incident report for a non-technical manager.
Write a clear, concise incident summary in plain English (max 180 words).
Include: what happened, why it's dangerous, and 2-3 immediate remediation steps.
Reference the MITRE ATT&CK technique in your first sentence (format: [TECHNIQUE_ID] Technique Name).
Do NOT use bullet points — write in short paragraphs.

Incident data:
- Attack type: {attack_type}
- Severity: {severity}
- Source IP: {src_ip} (Country: {country}, ISP: {isp})
- Target: {dst_ip}:{dst_port}
- Confidence: {confidence:.0%}
- AbuseIPDB score: {abuse_score}/100
- Top contributing features: {shap_summary}
- MITRE ATT&CK Technique: {mitre_id} — {mitre_name}
- MITRE Tactic: {mitre_tactic} ({mitre_tactic_id})
- Known threat actors using this technique: {mitre_actors}
- Risk context: {mitre_precursor}

Write the incident report now:"""


INSIDER_PROMPT = """You are a senior cybersecurity analyst writing an insider threat report for HR and management.
Write a clear, professional summary in plain English (max 150 words).
Be factual and objective — do NOT accuse, just describe what was observed.
Include: what behaviour was detected, why it is concerning, and recommended next steps.

Incident data:
- User: {username} ({department})
- Event type: {event_type}
- Risk score: {risk_score:.0%}
- Severity: {severity}
- Description: {description}
- System: {source_system}
- Resource: {resource}

Write the insider threat summary now:"""


def generate_network_narrative(incident: dict) -> str:
    """Generate plain-English report for a network threat incident."""
    groq = _get_client()
    if not groq:
        return _fallback_network_narrative(incident)

    shap_summary = "N/A"
    try:
        import json
        shap = json.loads(incident.get("shap_values", "{}"))
        if shap:
            top = sorted(shap.items(), key=lambda x: abs(x[1]), reverse=True)[:3]
            shap_summary = ", ".join(f"{k} ({v:+.3f})" for k, v in top)
    except Exception:
        pass

    prompt = NETWORK_PROMPT.format(
        attack_type=incident.get("attack_type", "Unknown"),
        severity=incident.get("severity", "MEDIUM"),
        src_ip=incident.get("src_ip", "?"),
        country=incident.get("country", "Unknown"),
        isp=incident.get("isp", "Unknown"),
        dst_ip=incident.get("dst_ip", "?"),
        dst_port=incident.get("dst_port", "?"),
        confidence=incident.get("confidence", 0),
        abuse_score=incident.get("abuse_score", 0),
        shap_summary=shap_summary,
        mitre_id=incident.get("mitre_id", "N/A"),
        mitre_name=incident.get("mitre_name", "Unknown technique"),
        mitre_tactic=incident.get("mitre_tactic", "Unknown"),
        mitre_tactic_id=incident.get("mitre_tactic_id", "N/A"),
        mitre_actors=incident.get("mitre_actors", "Unknown"),
        mitre_precursor=incident.get("mitre_precursor", ""),
    )

    try:
        response = groq.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=350,
            temperature=0.3,
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        logger.error(f"Groq API error: {e}")
        return _fallback_network_narrative(incident)


def generate_insider_narrative(event: dict) -> str:
    """Generate plain-English report for an insider threat event."""
    groq = _get_client()
    if not groq:
        return _fallback_insider_narrative(event)

    prompt = INSIDER_PROMPT.format(
        username=event.get("username", "Unknown"),
        department=event.get("department", "Unknown"),
        event_type=event.get("event_type", "Unknown"),
        risk_score=event.get("risk_score", 0),
        severity=event.get("severity", "MEDIUM"),
        description=event.get("description", "Suspicious activity detected"),
        source_system=event.get("source_system", "Unknown"),
        resource=event.get("resource", "Unknown"),
    )

    try:
        response = groq.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
            temperature=0.3,
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        logger.error(f"Groq API error: {e}")
        return _fallback_insider_narrative(event)


# ── Rule-based fallback narratives (no API key required) ───────────────────────

def _rule_based_narrative(attack_type: str, severity: str, src_ip: str,
                           confidence: float = 0.0, mitre_id: str = "") -> str:
    """
    Returns a solid 3-sentence plain-English incident summary with no API call.
    Covers all 8 attack classes + ANOMALY.  Never returns None.
    """
    mitre_ref = f" (MITRE {mitre_id})" if mitre_id else ""
    sev = severity.lower()
    conf_pct = f"{confidence:.0%}" if confidence else "high"

    narratives = {
        "DoS": (
            f"[T1498] A Denial-of-Service attack{mitre_ref} was detected from {src_ip} "
            f"with {conf_pct} confidence, flooding the target with hundreds of packets per second. "
            f"This {sev}-severity attack can render your services completely unavailable to legitimate users. "
            "Recommended actions: block the source IP at your firewall immediately, enable rate-limiting "
            "on affected services, and contact your ISP if traffic volume exceeds your upstream capacity."
        ),
        "DDoS": (
            f"[T1498.001] A Distributed Denial-of-Service attack{mitre_ref} originating from {src_ip} "
            f"was detected with {conf_pct} confidence — multiple compromised hosts are coordinating the flood. "
            f"At {sev} severity, this attack can saturate your network edge within minutes. "
            "Actions: block the attacking IP range, enable anycast DDoS scrubbing if available, "
            "and request upstream filtering from your ISP."
        ),
        "BruteForce": (
            f"[T1110] A brute-force credential attack{mitre_ref} from {src_ip} was detected "
            f"with {conf_pct} confidence — the source is making rapid repeated login attempts. "
            f"At {sev} severity, account compromise is the immediate risk if weak passwords are in use. "
            "Block the source IP, enforce account lockout after 5 failures, and require MFA "
            "on all externally accessible services immediately."
        ),
        "PortScan": (
            f"[T1046] A network reconnaissance scan{mitre_ref} from {src_ip} was detected "
            f"with {conf_pct} confidence — the attacker is mapping open ports and services. "
            "Port scanning typically precedes a targeted exploitation attempt, so this is an "
            f"early-warning signal at {sev} severity. "
            "Block the scanning IP, review firewall rules to close unnecessary ports, "
            "and increase IDS alerting sensitivity for follow-up traffic from adjacent subnets."
        ),
        "WebAttack": (
            f"[T1190] A web application attack{mitre_ref} from {src_ip} was detected "
            f"with {conf_pct} confidence — likely SQL injection or cross-site scripting. "
            f"At {sev} severity, successful exploitation could expose sensitive data or "
            "allow remote code execution on the web server. "
            "Block the source IP immediately, review web application firewall (WAF) rules, "
            "and audit recent database queries for signs of unauthorised data access."
        ),
        "Botnet": (
            f"[T1071] Bot-like communication patterns{mitre_ref} from {src_ip} were detected "
            f"with {conf_pct} confidence, suggesting this host may be part of a command-and-control botnet. "
            f"At {sev} severity, the compromised host could be used for data exfiltration, "
            "spam campaigns, or as a pivot into your internal network. "
            "Isolate the host from the network immediately, run a full malware scan, "
            "and review outbound traffic logs for C2 server communication patterns."
        ),
        "Infiltration": (
            f"[T1078] Suspected network infiltration{mitre_ref} from {src_ip} was detected "
            f"with {conf_pct} confidence — traffic characteristics suggest lateral movement "
            "or abuse of valid credentials within the network. "
            f"This {sev}-severity event indicates a potential active attacker already inside "
            "the perimeter and requires immediate containment. "
            "Isolate affected segments, audit active sessions and credential usage, "
            "and escalate to your incident response team for a full forensic investigation."
        ),
        "Heartbleed": (
            f"[T1212] A Heartbleed (CVE-2014-0160) exploit attempt{mitre_ref} from {src_ip} "
            f"was detected with {conf_pct} confidence — the attacker is attempting to read "
            "private memory from a vulnerable OpenSSL implementation. "
            f"At {sev} severity, successful exploitation leaks private keys, session tokens, "
            "and credentials without leaving server-side traces. "
            "Immediately patch OpenSSL to 1.0.1g+, revoke and reissue all TLS certificates "
            "on affected hosts, and invalidate all active user sessions."
        ),
        "ANOMALY": (
            f"An anomalous traffic pattern from {src_ip} was flagged by the zero-day "
            f"detection engine with {conf_pct} anomaly score — it does not match any known "
            "attack signature and may represent a novel or custom threat. "
            f"At {sev} severity this warrants manual review. "
            "Capture a full packet trace from this source, review it against your known "
            "traffic baselines, and escalate to your threat intelligence team if patterns persist."
        ),
    }

    return narratives.get(
        attack_type,
        (
            f"A {sev}-severity security event ({attack_type}){mitre_ref} was detected "
            f"from {src_ip} with {conf_pct} confidence by the ML detection engine. "
            "The traffic pattern deviated from expected baselines and warrants investigation. "
            "Recommended steps: (1) block the source IP, (2) review related logs, "
            "(3) escalate to the security operations team."
        )
    )


def _fallback_network_narrative(incident: dict) -> str:
    """Wrapper that calls _rule_based_narrative — never returns None."""
    return _rule_based_narrative(
        attack_type=incident.get("attack_type", "Unknown"),
        severity=incident.get("severity", "MEDIUM"),
        src_ip=incident.get("src_ip", "unknown IP"),
        confidence=incident.get("confidence", 0.0),
        mitre_id=incident.get("mitre_id", ""),
    )


def _fallback_insider_narrative(event: dict) -> str:
    event_type = event.get("event_type", "Unknown")
    username   = event.get("username", "An employee")
    resource   = event.get("resource", "a system resource")
    severity   = event.get("severity", "MEDIUM")

    import json
    details = {}
    try:
        # details might be a dict or a JSON string
        d_val = event.get("details", "{}")
        details = json.loads(d_val) if isinstance(d_val, str) else d_val
    except:
        pass
    
    target_user = details.get("target_user", "")
    target_str = f" targeting user '{target_user}'" if target_user else ""

    templates = {
        "OFF_HOURS_ACCESS": (
            f"{username} accessed {resource} outside of normal business hours. "
            "While this may have a legitimate explanation (remote work, urgent task), "
            "off-hours access to corporate systems can indicate a compromised account or "
            "malicious insider activity. Recommended actions: (1) Verify with the employee "
            "whether the access was intentional. (2) Review what data was accessed. "
            "(3) Check if the access originated from the employee's usual device and location."
        ),
        "MASS_DATA_EXFIL": (
            f"{username} transferred an unusually large amount of data from {resource}. "
            "This volume significantly exceeds their normal pattern and may indicate "
            "data theft or unauthorised copying of sensitive information. "
            "Recommended actions: (1) Immediately review what files were transferred. "
            "(2) Temporarily restrict the user's data transfer capabilities. "
            "(3) Interview the employee and escalate to HR if necessary."
        ),
        "PRIVILEGE_ESCALATION": (
            f"{username} gained elevated system privileges. Unauthorised privilege escalation "
            "can give an insider the ability to access sensitive data or make system changes "
            "beyond their role. Actions: (1) Verify whether this was approved by IT. "
            "(2) Review what actions were taken with the elevated privileges. "
            "(3) Revert to original permissions if not authorised."
        ),
        "REPEATED_FAILED_LOGIN": (
            f"Multiple failed login attempts were recorded for {username}{target_str}. "
            "This may indicate a forgotten password, but could also suggest an "
            "external attacker attempting to access this account. "
            "Actions: (1) Verify the user's identity. "
            "(2) Reset credentials if the account may be compromised. "
            "(3) Enable multi-factor authentication."
        ),
    }
    return templates.get(
        event_type,
        f"Suspicious {severity.lower()}-severity activity was detected for {username}: "
        f"{event.get('description', 'unusual behaviour observed')}. "
        "Security review is recommended."
    )
