"""
Attack Chain Correlation Engine
================================
Runs as a background thread. Maintains a 5-minute sliding window of events
grouped by source IP. Looks for multi-step attack chain patterns across
all ingested event sources.

5 Rules (3 network-only, 2 cross-source ready):
  Rule 1: PortScan → BruteForce           CRITICAL — Recon + Credential Attack
  Rule 2: BruteForce → Infiltration       CRITICAL — Credential Compromise → Lateral Movement
  Rule 3: DDoS + PortScan                 HIGH     — DDoS Smokescreen + Active Recon
  Rule 4: WebAttack → Infiltration        CRITICAL — Web Compromise → Lateral Movement
  Rule 5: Botnet → DDoS                   HIGH     — C2-Directed DDoS Amplification

Cross-source (Rules 4 & 5 upgrade when agent events are present):
  When Windows Event 4625 failures (from agent) coincide with network
  BruteForce incidents, a cross-source CRITICAL chain is raised.
"""
import json
import uuid
import threading
import time
from datetime import datetime, timedelta
from collections import defaultdict
from loguru import logger

WINDOW_MINUTES = 15
POLL_SECONDS   = 30   # run every 30 seconds

# ── Correlation Rules ─────────────────────────────────────────────────────────
# Each rule: (attack_types_required: set, chain_type: str, severity: str)
CHAIN_RULES = [
    (
        {"PortScan", "BruteForce"},
        "Recon + Credential Attack",
        "CRITICAL",
    ),
    (
        {"BruteForce", "Infiltration"},
        "Credential Compromise -> Lateral Movement",
        "CRITICAL",
    ),
    (
        {"DDoS", "PortScan"},
        "DDoS Smokescreen + Active Reconnaissance",
        "HIGH",
    ),
    (
        {"WebAttack", "Infiltration"},
        "Web Compromise -> Lateral Movement",
        "CRITICAL",
    ),
    (
        {"Botnet", "DDoS"},
        "Botnet C2 -> DDoS Amplification",
        "HIGH",
    ),
    (
        {"PortScan", "WebAttack"},
        "Reconnaissance -> Web Exploitation",
        "HIGH",
    ),
    (
        {"BruteForce", "Botnet"},
        "Credential Attack + C2 Persistence",
        "CRITICAL",
    ),
    (
        {"PortScan", "DoS", "WebAttack"},
        "Multi-Vector Attack (Recon + DoS + Web Exploitation)",
        "CRITICAL",
    ),
]


class CorrelationEngine:
    def __init__(self):
        self._stop_event = threading.Event()
        self._thread     = None
        self._started    = False

    def start(self):
        if self._started:
            return
        self._thread  = threading.Thread(target=self._loop, daemon=True, name="correlator")
        self._thread.start()
        self._started = True
        logger.info(
            f"Correlation Engine started — "
            f"{WINDOW_MINUTES}-min window, {len(CHAIN_RULES)} rules, poll={POLL_SECONDS}s"
        )

    def stop(self):
        self._stop_event.set()

    # ── Main poll loop ────────────────────────────────────────────────────────

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self._run_correlation()
            except Exception as e:
                logger.error(f"Correlator loop error: {e}")
            time.sleep(POLL_SECONDS)

    def _run_correlation(self):
        from app.utils import db

        cutoff = (datetime.now() - timedelta(minutes=WINDOW_MINUTES)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        try:
            recent = db.execute_query(
                "SELECT id, src_ip, dst_ip, attack_type, severity, confidence, "
                "timestamp, mitre_id, abuse_score "
                "FROM incidents "
                "WHERE timestamp >= %s AND attack_type != 'BENIGN' "
                "ORDER BY timestamp ASC",
                (cutoff,),
            )
        except Exception as e:
            logger.debug(f"Correlator: DB query failed: {e}")
            return

        if not recent or len(recent) < 2:
            return

        # Group by source IP
        by_ip = defaultdict(list)
        for row in recent:
            by_ip[row["src_ip"]].append(row)

        for src_ip, events in by_ip.items():
            if len(events) < 2:
                continue
            attack_set = {e["attack_type"] for e in events}
            for required_types, chain_type, severity in CHAIN_RULES:
                if required_types.issubset(attack_set):
                    involved = [e for e in events if e["attack_type"] in required_types]
                    self._create_chain(
                        db,
                        src_ip=src_ip,
                        machine_id=None,
                        chain_type=chain_type,
                        severity=severity,
                        constituent_ids=[e["id"] for e in involved],
                        events=involved,
                    )

        # ── Cross-source: agent anomalies + network incidents ────────────────
        self._correlate_with_agent_events(db, recent)

    def _correlate_with_agent_events(self, db, network_events: list):
        """
        Cross-source Rule: Windows failed logins (agent anomaly) + BruteForce
        network incident from same IP → "External Brute Force — Active Intrusion Attempt".
        """
        try:
            cutoff = (datetime.now() - timedelta(minutes=WINDOW_MINUTES)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            agent_anomalies = db.execute_query(
                "SELECT machine_id, src_ip, anomaly_type, severity, timestamp "
                "FROM agent_anomalies WHERE timestamp >= %s",
                (cutoff,),
            )
        except Exception:
            return  # agent_anomalies table may not exist yet

        if not agent_anomalies:
            return

        # IPs with repeated failed logins in agent anomalies
        failed_login_ips = {
            a["src_ip"] for a in agent_anomalies
            if a.get("anomaly_type") == "REPEATED_FAILED_LOGIN"
        }
        # IPs with BruteForce in network events
        brute_ips = {
            e["src_ip"] for e in network_events
            if e.get("attack_type") == "BruteForce"
        }
        # Intersection = cross-source hit
        for ip in failed_login_ips & brute_ips:
            involved = [e for e in network_events
                        if e["src_ip"] == ip and e["attack_type"] == "BruteForce"]
            self._create_chain(
                db,
                src_ip=ip,
                machine_id=None,  # will be filled from agent record when available
                chain_type="[CROSS-SOURCE] External Brute Force - Active Intrusion Attempt",
                severity="CRITICAL",
                constituent_ids=[e["id"] for e in involved],
                events=involved,
            )

    # ── Chain writer (idempotent) ─────────────────────────────────────────────

    def _create_chain(self, db, src_ip: str, machine_id, chain_type: str,
                      severity: str, constituent_ids: list, events: list):
        """Insert a correlated incident — idempotent (won't duplicate within 10 min)."""
        try:
            # Idempotency window: 10 minutes for the same chain type + IP
            dedup_cutoff = (datetime.now() - timedelta(minutes=10)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            existing = db.execute_query(
                "SELECT id FROM correlated_incidents "
                "WHERE src_ip = %s AND chain_type = %s "
                "AND first_event_timestamp >= %s",
                (src_ip, chain_type, dedup_cutoff),
            )
            if existing:
                return  # already recorded this chain

            timestamps = []
            for e in events:
                t = e.get("timestamp")
                if t:
                    if isinstance(t, str):
                        try:
                            timestamps.append(datetime.fromisoformat(str(t)))
                        except Exception:
                            pass
                    elif isinstance(t, datetime):
                        timestamps.append(t)

            first_ts = min(timestamps).strftime("%Y-%m-%d %H:%M:%S") if timestamps else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            last_ts  = max(timestamps).strftime("%Y-%m-%d %H:%M:%S") if timestamps else datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            chain_id = str(uuid.uuid4())

            db.execute_query(
                """
                INSERT INTO correlated_incidents
                  (chain_id, chain_type, src_ip, machine_id, severity,
                   constituent_ids, first_event_timestamp, last_event_timestamp, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'OPEN')
                """,
                (
                    chain_id, chain_type, src_ip, machine_id, severity,
                    json.dumps(constituent_ids),
                    first_ts, last_ts,
                ),
                fetch=False,
            )
            logger.warning(
                f"🔗 CORRELATION [{severity}] {chain_type} | "
                f"src={src_ip} constituents={len(constituent_ids)}"
            )
        except Exception as e:
            logger.error(f"Correlator _create_chain error: {e}")


# Module-level singleton
correlation_engine = CorrelationEngine()
