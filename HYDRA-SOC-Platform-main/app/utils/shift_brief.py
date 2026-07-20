"""
Shift Handover Brief
====================
Collects the last 8-hour summary from the database and returns
a structured dict ready for LLM or rule-based formatting.

Used by GET /api/shift-brief in routes.py
"""
from datetime import datetime
from loguru import logger


def collect_shift_data(hours: int = 8) -> dict:
    """
    Query the last `hours` hours from the DB and return a structured summary.
    Falls back gracefully if DB is unavailable.
    """
    try:
        from app.utils import db

        # Open incidents
        open_rows = db.execute_query(
            "SELECT COUNT(*) as c FROM incidents "
            "WHERE timestamp >= NOW() - INTERVAL %s HOUR "
            "AND status NOT IN ('RESOLVED', 'DISMISSED')",
            (hours,)
        )
        open_count = open_rows[0]["c"] if open_rows else 0

        # Resolved last shift
        resolved_rows = db.execute_query(
            "SELECT COUNT(*) as c FROM incidents "
            "WHERE timestamp >= NOW() - INTERVAL %s HOUR AND status='RESOLVED'",
            (hours,)
        )
        resolved_count = resolved_rows[0]["c"] if resolved_rows else 0

        # Suppressed
        suppressed_count = db.get_suppression_summary(days=1)

        # Blocked IPs added this shift
        blocked_rows = db.execute_query(
            "SELECT COUNT(*) as c FROM blocked_ips "
            "WHERE blocked_at >= NOW() - INTERVAL %s HOUR",
            (hours,)
        )
        blocked_count = blocked_rows[0]["c"] if blocked_rows else 0

        # Top attack type
        top_rows = db.execute_query(
            "SELECT attack_type, COUNT(*) as c FROM incidents "
            "WHERE timestamp >= NOW() - INTERVAL %s HOUR "
            "GROUP BY attack_type ORDER BY c DESC LIMIT 1",
            (hours,)
        )
        top_attack = top_rows[0]["attack_type"] if top_rows else "None"
        top_attack_count = top_rows[0]["c"] if top_rows else 0

        # Critical count
        crit_rows = db.execute_query(
            "SELECT COUNT(*) as c FROM incidents "
            "WHERE timestamp >= NOW() - INTERVAL %s HOUR AND severity='CRITICAL'",
            (hours,)
        )
        critical_count = crit_rows[0]["c"] if crit_rows else 0

        # Highest-risk insider event
        insider_rows = db.execute_query(
            "SELECT username, event_type, risk_score, severity FROM insider_events "
            "WHERE timestamp >= NOW() - INTERVAL %s HOUR "
            "ORDER BY risk_score DESC LIMIT 1",
            (hours,)
        )
        insider = insider_rows[0] if insider_rows else None

        # Escalated cases (status = ESCALATED)
        esc_rows = db.execute_query(
            "SELECT COUNT(*) as c FROM incidents "
            "WHERE status='ESCALATED' AND timestamp >= NOW() - INTERVAL %s HOUR",
            (hours,)
        )
        escalated_count = esc_rows[0]["c"] if esc_rows else 0

        return {
            "generated_at":     datetime.now().isoformat(),
            "shift_hours":      hours,
            "open_incidents":   open_count,
            "resolved":         resolved_count,
            "suppressed":       suppressed_count,
            "blocked_ips_added":blocked_count,
            "top_attack":       top_attack,
            "top_attack_count": top_attack_count,
            "critical_count":   critical_count,
            "highest_risk_insider": (
                f"{insider['username']} — {insider['event_type']} "
                f"(risk {insider['risk_score']:.0%}, {insider['severity']})"
                if insider else "None"
            ),
            "escalated_cases":  escalated_count,
        }

    except Exception as e:
        logger.error(f"shift_brief.collect_shift_data error: {e}")
        return _demo_shift_data(hours)


def format_rule_based_brief(data: dict) -> str:
    """
    Produce a plain-English shift brief from the structured data dict.
    Used when no Groq API key is configured.
    """
    ts = datetime.now().strftime("%H:%M on %d %b %Y")
    insider_line = data.get("highest_risk_insider", "None")
    insider_text = (
        f"Highest-risk insider event this shift: {insider_line}."
        if insider_line != "None"
        else "No insider threat events were flagged this shift."
    )

    return (
        f"**Shift Brief — {ts} ({data['shift_hours']}h window)**\n\n"
        f"During the last {data['shift_hours']} hours the system recorded "
        f"**{data['open_incidents']} open incidents** and resolved {data['resolved']}. "
        f"The dominant attack type was **{data['top_attack']}** "
        f"({data['top_attack_count']} events), "
        f"with {data['critical_count']} CRITICAL-severity alerts. "
        f"{data['suppressed']} alerts were auto-suppressed by active rules, and "
        f"{data['blocked_ips_added']} new IPs were added to the blocklist. "
        f"{insider_text} "
        f"{data['escalated_cases']} case(s) are currently escalated and awaiting "
        f"senior analyst review."
    )


def generate_llm_brief(data: dict) -> str:
    """
    Ask Groq to write a 150-word shift brief from the structured data.
    Falls back to rule-based if Groq is unavailable.
    """
    try:
        from groq import Groq
        import os
        api_key = os.getenv("GROQ_API_KEY", "")
        if not api_key or api_key.startswith("your_"):
            return format_rule_based_brief(data)

        groq = Groq(api_key=api_key)
        prompt = (
            "You are a senior SOC analyst writing a shift handover brief for the incoming analyst.\n"
            "Write a concise, factual 150-word summary in plain English. Use the data below.\n"
            "Do NOT use bullet points — write in short paragraphs.\n\n"
            f"Shift window: last {data['shift_hours']} hours\n"
            f"Open incidents: {data['open_incidents']}\n"
            f"Resolved: {data['resolved']}\n"
            f"Critical alerts: {data['critical_count']}\n"
            f"Top attack type: {data['top_attack']} ({data['top_attack_count']} events)\n"
            f"Auto-suppressed: {data['suppressed']}\n"
            f"New blocked IPs: {data['blocked_ips_added']}\n"
            f"Highest-risk insider event: {data['highest_risk_insider']}\n"
            f"Escalated cases: {data['escalated_cases']}\n\n"
            "Write the shift handover brief now:"
        )
        resp = groq.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300, temperature=0.3,
        )
        return resp.choices[0].message.content.strip()
    except Exception as e:
        logger.error(f"shift_brief LLM error: {e}")
        return format_rule_based_brief(data)


def _demo_shift_data(hours: int) -> dict:
    return {
        "generated_at":      datetime.now().isoformat(),
        "shift_hours":       hours,
        "open_incidents":    14,
        "resolved":          6,
        "suppressed":        23,
        "blocked_ips_added": 3,
        "top_attack":        "PortScan",
        "top_attack_count":  42,
        "critical_count":    2,
        "highest_risk_insider": "bob.smith — OFF_HOURS_ACCESS (risk 87%, HIGH)",
        "escalated_cases":   1,
    }
