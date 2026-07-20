"""
Database connection and helper utilities.
"""
import os
import json
import mysql.connector
from mysql.connector import pooling
from dotenv import load_dotenv
from loguru import logger

load_dotenv()

# Connection pool (efficient reuse of DB connections)
_pool = None

def get_pool():
    global _pool
    if _pool is None:
        try:
            _pool = pooling.MySQLConnectionPool(
                pool_name="soc_pool",
                pool_size=5,
                host=os.getenv("DB_HOST", "127.0.0.1"),
                port=int(os.getenv("DB_PORT", 3306)),
                database=os.getenv("DB_NAME", "soc_db"),
                user=os.getenv("DB_USER", "root"),
                password=os.getenv("DB_PASSWORD", ""),
                charset="utf8mb4",
                autocommit=True,
                connection_timeout=2,
            )
        except Exception as e:
            logger.error(f"Failed to initialize DB pool: {e}. Running in NO-DB (demo only) mode.")
            return None
    return _pool


def get_connection():
    """Get a connection from the pool."""
    pool = get_pool()
    if pool is None:
        raise Exception("Database connection pool not available")
    return pool.get_connection()


def execute_query(sql: str, params=None, fetch=True):
    """Execute a query and return results (or None for INSERT/UPDATE)."""
    conn = None
    cursor = None
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(sql, params or ())
        if fetch:
            return cursor.fetchall()
        conn.commit()
        return cursor.lastrowid
    except Exception as e:
        logger.error(f"DB error: {e}")
        raise
    finally:
        if cursor:
            try: cursor.close()
            except: pass
        if conn:
            try: conn.close()
            except: pass

def init_db():
    """Read schema.sql and initialize the database if needed."""
    conn = None
    cursor = None
    try:
        from pathlib import Path
        schema_path = Path(__file__).parent.parent.parent / "sql" / "schema.sql"
        if not schema_path.exists():
            logger.warning(f"Schema file not found at {schema_path}")
            return

        with open(schema_path, "r") as f:
            sql_commands = f.read().split(";")
        
        conn = get_connection()
        cursor = conn.cursor()
        for cmd in sql_commands:
            cmd = cmd.strip()
            if cmd and not cmd.startswith("--"):
                try:
                    cursor.execute(cmd)
                except Exception as ex:
                    # Ignore "Database already exists" or "Table already exists" if they happen
                    if "already exists" not in str(ex).lower():
                        logger.debug(f"Init SQL skip: {ex}")
        conn.commit()
        logger.success("Database initialized successfully.")
    except Exception as e:
        logger.error(f"Database auto-init failed: {e}")
    finally:
        if cursor:
            try: cursor.close()
            except: pass
        if conn:
            try: conn.close()
            except: pass


def insert_incident(data: dict) -> int:
    """Insert a network incident and return its ID."""
    sql = """
        INSERT INTO incidents
            (src_ip, dst_ip, src_port, dst_port, protocol,
             attack_type, severity, confidence, country, city, isp,
             latitude, longitude, abuse_score, vt_positives, 
             narrative, mitre_id, mitre_tactic,
             shap_values, raw_features, status, analyst_notes)
        VALUES
            (%(src_ip)s, %(dst_ip)s, %(src_port)s, %(dst_port)s, %(protocol)s,
             %(attack_type)s, %(severity)s, %(confidence)s, %(country)s, %(city)s, %(isp)s,
             %(latitude)s, %(longitude)s, %(abuse_score)s, %(vt_positives)s, 
             %(narrative)s, %(mitre_id)s, %(mitre_tactic)s,
             %(shap_values)s, %(raw_features)s, %(status)s, %(analyst_notes)s)
    """
    # Defaults
    data.setdefault("mitre_id",    None)
    data.setdefault("mitre_tactic", None)
    data.setdefault("status",      "NEW")
    data.setdefault("analyst_notes", None)
    return execute_query(sql, data, fetch=False)


def update_incident(incident_id: int, status: str = None, notes: str = None):
    """Update incident status and/or analyst notes."""
    updates = []
    params = []
    if status:
        updates.append("status = %s")
        params.append(status)
    if notes:
        updates.append("analyst_notes = %s")
        params.append(notes)

    if not updates:
        return

    sql = f"UPDATE incidents SET {', '.join(updates)} WHERE id = %s"
    params.append(incident_id)
    execute_query(sql, params, fetch=False)


def get_incident_by_id(incident_id: int):
    """Retrieve a single incident by its ID."""
    rows = execute_query("SELECT * FROM incidents WHERE id = %s", (incident_id,))
    return rows[0] if rows else None


def insert_insider_event(data: dict) -> int:
    """Insert an insider threat event."""
    sql = """
        INSERT INTO insider_events
            (username, user_id, department, event_type, severity,
             risk_score, source_system, resource, details, narrative)
        VALUES
            (%(username)s, %(user_id)s, %(department)s, %(event_type)s, %(severity)s,
             %(risk_score)s, %(source_system)s, %(resource)s, %(details)s, %(narrative)s)
    """
    return execute_query(sql, data, fetch=False)


def get_recent_incidents(limit=50, filters=None):
    if not filters:
        return execute_query(
            "SELECT * FROM incidents ORDER BY timestamp DESC LIMIT %s", (limit,)
        )
    
    conditions = []
    params = []
    
    if filters.get("severity"):
        conditions.append("severity = %s")
        params.append(filters["severity"])
        
    if filters.get("attack_type"):
        conditions.append("attack_type = %s")
        params.append(filters["attack_type"])
        
    if filters.get("status"):
        conditions.append("status = %s")
        params.append(filters["status"])
        
    if filters.get("src_ip"):
        conditions.append("src_ip LIKE %s")
        params.append(f"%{filters['src_ip']}%")

    if filters.get("global_search"):
        search = f"%{filters['global_search']}%"
        conditions.append("(src_ip LIKE %s OR attack_type LIKE %s OR severity LIKE %s OR country LIKE %s)")
        params.extend([search, search, search, search])
        
    where_clause = ""
    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)
        
    sql = f"SELECT * FROM incidents {where_clause} ORDER BY timestamp DESC LIMIT %s"
    params.append(limit)
    
    return execute_query(sql, tuple(params))


def get_recent_insider_events(limit=50):
    return execute_query(
        "SELECT * FROM insider_events ORDER BY timestamp DESC LIMIT %s", (limit,)
    )


def get_attack_counts_by_type(hours=24):
    return execute_query("""
        SELECT attack_type, COUNT(*) as count,
               AVG(confidence) as avg_confidence,
               SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) as critical_count
        FROM incidents
        WHERE timestamp >= NOW() - INTERVAL %s HOUR
        GROUP BY attack_type
        ORDER BY count DESC
    """, (hours,))


def get_top_source_ips(limit=10, hours=24):
    return execute_query("""
        SELECT src_ip, COUNT(*) as count, MAX(severity) as max_severity,
               GROUP_CONCAT(DISTINCT attack_type) as attack_types,
               MAX(country) as country
        FROM incidents
        WHERE timestamp >= NOW() - INTERVAL %s HOUR
        GROUP BY src_ip
        ORDER BY count DESC
        LIMIT %s
    """, (hours, limit))


def get_timeline_data(hours=24):
    return execute_query("""
        SELECT DATE_FORMAT(timestamp, '%%Y-%%m-%%d %%H:00:00') as hour,
               attack_type, COUNT(*) as count
        FROM incidents
        WHERE timestamp >= NOW() - INTERVAL %s HOUR
        GROUP BY hour, attack_type
        ORDER BY hour
    """, (hours,))


def is_ip_blocked(ip: str) -> bool:
    rows = execute_query(
        "SELECT id FROM blocked_ips WHERE ip_address=%s AND is_active=TRUE", (ip,)
    )
    return len(rows) > 0


def block_ip(ip: str, reason: str):
    import subprocess
    from datetime import datetime
    from pathlib import Path
    execute_query(
        "INSERT IGNORE INTO blocked_ips (ip_address, reason) VALUES (%s, %s)",
        (ip, reason), fetch=False
    )
    # Also update incidents table
    execute_query(
        "UPDATE incidents SET is_blocked=TRUE WHERE src_ip=%s", (ip,), fetch=False
    )
    
    # 1. VISUAL DEMO REMEDIATION: Write to blocked_ips.txt
    try:
        # Get absolute path to the project root
        root_dir = Path(__file__).parent.parent.parent
        firewall_file = root_dir / "blocked_ips.txt"
        with open(firewall_file, "a") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"[{timestamp}] BLOCK IN IP {ip} # Reason: {reason}\n")
        logger.info(f"🛡️ VISUAL REMEDIATION: Appended {ip} to {firewall_file.name}")
    except Exception as e:
        logger.error(f"Failed to write to blocked_ips.txt: {e}")

    # 2. Active Firewall Remediation (Windows Defender)
    try:
        if os.name == 'nt':
            rule_name = f"SOC_BLOCK_{ip}"
            cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir=in action=block remoteip={ip}'
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            subprocess.run(cmd, shell=True, startupinfo=startupinfo, timeout=2)
            logger.warning(f"🛡️ ACTIVE REMEDIATION: Windows Firewall Block Rule created for {ip}")
    except Exception as e:
        logger.error(f"Firewall block failed for {ip}. (Requires Admin privileges). Error: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# Block 3 — FP Dismissal & Suppression helpers
# ─────────────────────────────────────────────────────────────────────────────

def insert_dismissal(data: dict) -> int:
    """Save an FP dismissal record."""
    sql = """
        INSERT INTO fp_dismissals
            (incident_id, reason_category, free_text, analyst,
             confidence_rating, feature_hash)
        VALUES
            (%(incident_id)s, %(reason_category)s, %(free_text)s, %(analyst)s,
             %(confidence_rating)s, %(feature_hash)s)
    """
    data.setdefault("free_text", None)
    data.setdefault("analyst", "analyst")
    data.setdefault("confidence_rating", "unsure")
    data.setdefault("feature_hash", None)
    return execute_query(sql, data, fetch=False)


def get_dismissals(days=30):
    """Return all dismissals in the last N days."""
    return execute_query(
        "SELECT * FROM fp_dismissals WHERE timestamp >= NOW() - INTERVAL %s DAY "
        "ORDER BY timestamp DESC", (days,)
    )


def insert_suppression_rule(rule_json: dict, ttl_days: int = 7) -> int:
    """Insert a proposed (inactive) suppression rule."""
    sql = """
        INSERT INTO suppression_rules (rule_json, ttl_days, is_active)
        VALUES (%s, %s, FALSE)
    """
    return execute_query(sql, (json.dumps(rule_json), ttl_days), fetch=False)


def get_pending_suppression_rules():
    """Return proposed rules not yet approved."""
    try:
        return execute_query(
            "SELECT * FROM suppression_rules WHERE is_active=FALSE ORDER BY proposed_at DESC"
        )
    except Exception:
        return []


def get_active_suppression_rules():
    """Return currently active suppression rules."""
    try:
        return execute_query(
            "SELECT * FROM suppression_rules "
            "WHERE is_active=TRUE "
            "AND DATE_ADD(created_at, INTERVAL ttl_days DAY) >= NOW() "
            "ORDER BY created_at DESC"
        )
    except Exception:
        return []


def approve_rule(rule_id: int, analyst: str = "analyst"):
    execute_query(
        "UPDATE suppression_rules SET is_active=TRUE, approved_by=%s, created_at=NOW() "
        "WHERE id=%s",
        (analyst, rule_id), fetch=False
    )


def reject_rule(rule_id: int):
    execute_query(
        "DELETE FROM suppression_rules WHERE id=%s AND is_active=FALSE",
        (rule_id,), fetch=False
    )


def check_suppression(incident: dict) -> int | None:
    """
    Check if an incident matches any active suppression rule.
    Returns rule_id if suppressed, None otherwise.
    """
    try:
        rules = get_active_suppression_rules()
        for rule in rules:
            try:
                rj = rule["rule_json"]
                r = json.loads(rj) if isinstance(rj, str) else rj
                match = True
                if "attack_type" in r and r["attack_type"] != incident.get("attack_type"):
                    match = False
                if "reason_category" in r:
                    # reason_category in rule — no direct match on incident, trust hash
                    pass
                if "feature_hash" in r and r["feature_hash"] != incident.get("feature_hash"):
                    match = False
                if match:
                    return rule["id"]
            except Exception:
                continue
    except Exception as e:
        logger.warning(f"Suppression check error (table might be missing): {e}")
    return None


def log_suppression(rule_id: int, summary: str):
    execute_query(
        "INSERT INTO suppression_log (rule_id, incident_summary) VALUES (%s, %s)",
        (rule_id, summary), fetch=False
    )


def get_suppression_summary(days=7):
    """Count suppressions in the last N days."""
    try:
        rows = execute_query(
            "SELECT COUNT(*) as total FROM suppression_log "
            "WHERE suppressed_at >= NOW() - INTERVAL %s DAY", (days,)
        )
        return rows[0]["total"] if rows else 0
    except Exception as e:
        logger.warning(f"Could not fetch suppression summary (table might be missing): {e}")
        return 0


# ─────────────────────────────────────────────────────────────────────────────
# Crown Jewels — high-value assets for the Crystal Ball / predictive engine
# ─────────────────────────────────────────────────────────────────────────────

_DEFAULT_CROWN_JEWELS = [
    {"name": "Core Database Server",    "ip": "10.0.0.10", "type": "Database",       "criticality": "CRITICAL"},
    {"name": "Active Directory DC",     "ip": "10.0.0.1",  "type": "Identity",       "criticality": "CRITICAL"},
    {"name": "Finance File Share",      "ip": "10.0.0.20", "type": "File Server",    "criticality": "HIGH"},
    {"name": "HR Data Store",           "ip": "10.0.0.21", "type": "File Server",    "criticality": "HIGH"},
    {"name": "Customer Portal (Web)",   "ip": "10.0.0.80", "type": "Web Server",     "criticality": "HIGH"},
    {"name": "Backup Server",           "ip": "10.0.0.99", "type": "Backup",         "criticality": "MEDIUM"},
    {"name": "Dev / CI Server",         "ip": "10.0.0.50", "type": "Build System",   "criticality": "MEDIUM"},
]


def get_crown_jewels() -> list:
    """
    Return a list of high-value internal assets (Crown Jewels).
    Tries the DB crown_jewels table first; falls back to a hardcoded
    default list so the Crystal Ball endpoint always returns useful data.
    """
    try:
        rows = execute_query(
            "SELECT name, ip, type, criticality FROM crown_jewels "
            "ORDER BY FIELD(criticality,'CRITICAL','HIGH','MEDIUM','LOW')"
        )
        if rows:
            return rows
    except Exception:
        pass  # Table may not exist yet — use the default list below
    return _DEFAULT_CROWN_JEWELS

