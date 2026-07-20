"""
Alerting Engine
===============
Handles asynchronous dispatch of high-severity alerts to external channels 
like Slack and Email. For the demo environment, "Simulated SMTP" is used 
to safely output rich emails directly to the server logs without needing real
passwords or API keys.
"""
import time
import threading
from loguru import logger
from app.utils.db import execute_query

def dispatch_alerts(incident: dict):
    """Asynchronously evaluate and dispatch alerts for a new incident."""
    # Only thread off to avoid blocking the main API response
    thread = threading.Thread(target=_process_alerts, args=(incident,))
    thread.daemon = True
    thread.start()

def _process_alerts(incident: dict):
    try:
        # Check active settings
        settings = execute_query("SELECT channel, destination, min_severity FROM alert_settings WHERE is_active = TRUE")
        if not settings:
            return  # No active alert destinations

        severity = incident.get("severity", "MEDIUM").upper()
        severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        target_rank = severity_rank.get(severity, 2)

        for setting in settings:
            min_rank = severity_rank.get(setting.get("min_severity", "HIGH").upper(), 3)
            
            # Skip if incident severity isn't high enough for this specific channel
            if target_rank < min_rank:
                continue

            channel = setting.get("channel", "").upper()
            dest = setting.get("destination", "unknown")

            if channel == "EMAIL":
                _send_simulated_email(dest, incident)
            elif channel == "SLACK":
                _send_simulated_slack(dest, incident)

    except Exception as e:
        logger.error(f"Alert Dispatch Error: {e}")

def _send_simulated_email(address: str, incident: dict):
    """Dispatches a real SMTP email if .env is populated, otherwise logs it."""
    import os
    import smtplib
    from email.mime.text import MIMEText
    
    subject = f"[{incident.get('severity', 'UNKNOWN')}] SOC Alert: {incident.get('attack_type', 'Suspicious Activity')}"
    body = (
        f"Incident ID: #{incident.get('id', 'N/A')}\n"
        f"Source IP:   {incident.get('src_ip', 'Unknown')}\n"
        f"Confidence:  {incident.get('confidence', 0)}%\n\n"
        f"Narrative:\n{incident.get('narrative', 'None required.')}\n"
    )
    
    smtp_server = os.getenv("SMTP_SERVER")
    smtp_user = os.getenv("SMTP_USER")
    smtp_pass = os.getenv("SMTP_PASS")
    
    if smtp_server and smtp_user and smtp_pass:
        try:
            msg = MIMEText(body)
            msg['Subject'] = subject
            msg['From'] = smtp_user
            msg['To'] = address
            
            with smtplib.SMTP_SSL(smtp_server, 465) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
            logger.info(f"📧 REAL SMTP DISPATCH successful to {address}")
            return
        except Exception as e:
            logger.error(f"Failed to send real SMTP email: {e}")
            logger.warning("Falling back to Simulated output...")

    # Prettify the console output for the Viva if no real SMTP exists
    logger.info("=" * 60)
    logger.info(f"📧 SIMULATED SMTP DISPATCH (Add SMTP_SERVER to .env for real emails)")
    logger.info(f"   To:      {address}")
    logger.info(f"   Subject: {subject}")
    logger.info("-" * 60)
    logger.info(f"   Incident ID: #{incident.get('id', 'N/A')}")
    logger.info(f"   Source IP:   {incident.get('src_ip', 'Unknown')}")
    logger.info(f"   Confidence:  {incident.get('confidence', 0)}%")
    if incident.get('narrative'):
        logger.info(f"   Narrative:   {incident.get('narrative')[:100]}...")
    logger.info("=" * 60)

def _send_simulated_slack(webhook_url: str, incident: dict):
    """Dispatches a REAL Slack Webhook HTTP POST."""
    import requests
    
    sev = incident.get('severity', 'HIGH')
    emoji = '🚨' if sev == 'CRITICAL' else '⚠️'
    payload = {
        'text': (
            f'{emoji} *{sev} — {incident.get("attack_type")} Detected*\n'
            f'> *Source IP:* {incident.get("src_ip")}\n'
            f'> *Target:* {incident.get("dst_ip")}:{incident.get("dst_port", "?")}\n'
            f'> *Confidence:* {incident.get("confidence", 0):.0%}\n'
            f'> <http://localhost:5005/incidents|View Dashboard>'
        )
    }
    try:
        if "http" in webhook_url:
            # Discord native support
            if "discord" in webhook_url:
                payload["text"] = payload["text"].replace('<http://localhost:5005/incidents|View Dashboard>', '[View Dashboard](http://localhost:5005/incidents)')
                payload = {"content": payload["text"]}

            r = requests.post(webhook_url, json=payload, timeout=5)
            if r.status_code >= 400:
                logger.error(f"Webhook failed with status {r.status_code}: {r.text}")
            else:
                logger.info(f"💬 REAL WEBHOOK POST delivered to {webhook_url[:40]}...")
        else:
            logger.info(f"💬 SIMULATED WEBHOOK POST: {payload['text'][:50]} (Add real webhook to DB for live)")
    except Exception as e:
        logger.warning(f"Failed to push to Webhook: {e}")

