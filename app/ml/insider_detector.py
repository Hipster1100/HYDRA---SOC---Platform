"""
Insider Threat Detection
========================
Analyses user behaviour events against their normal baseline.
Detects: off-hours access, privilege escalation, mass data exfil,
lateral movement, policy violations, repeated failed logins.
"""
import json
from datetime import datetime, time
from loguru import logger


# Risk score thresholds
RISK_THRESHOLD_MEDIUM   = 0.4
RISK_THRESHOLD_HIGH     = 0.65
RISK_THRESHOLD_CRITICAL = 0.85


class InsiderThreatDetector:
    """Analyses user activity events and scores them."""

    def analyse_event(self, event: dict, baseline: dict | None = None) -> dict | None:
        """
        Analyse a single user event.

        event = {
            username, user_id, department,
            event_type: "LOGIN" | "FILE_ACCESS" | "DOWNLOAD" | "PRIVILEGE_CHANGE" |
                        "FAILED_LOGIN" | "RESOURCE_ACCESS" | "DATA_TRANSFER",
            timestamp, source_system, resource,
            bytes_transferred, login_count_today, failed_attempts,
            accessed_classification, ...
        }

        baseline = row from user_baselines table (or None for defaults)

        Returns detected incident dict or None if benign.
        """
        username   = event.get("username", "unknown")
        event_type = event.get("event_type", "")
        ts         = event.get("timestamp", datetime.now())
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts)

        results = []

        # ── 1. Off-hours access ──────────────────────────────────────────────
        if event_type in ("LOGIN", "FILE_ACCESS", "DOWNLOAD"):
            result = self._check_off_hours(event, baseline, ts)
            if result:
                results.append(result)

        # ── 2. Repeated failed logins ────────────────────────────────────────
        if event_type == "FAILED_LOGIN":
            result = self._check_failed_logins(event)
            if result:
                results.append(result)

        # ── 3. Privilege escalation ──────────────────────────────────────────
        if event_type == "PRIVILEGE_CHANGE":
            result = self._check_privilege_escalation(event)
            if result:
                results.append(result)

        # ── 4. Mass data exfiltration ────────────────────────────────────────
        if event_type in ("DOWNLOAD", "DATA_TRANSFER"):
            result = self._check_mass_exfil(event, baseline)
            if result:
                results.append(result)

        # ── 5. Lateral movement ──────────────────────────────────────────────
        if event_type == "RESOURCE_ACCESS":
            result = self._check_lateral_movement(event, baseline)
            if result:
                results.append(result)

        # ── 6. Sensitive resource access ─────────────────────────────────────
        if event_type in ("FILE_ACCESS", "RESOURCE_ACCESS"):
            result = self._check_sensitive_access(event)
            if result:
                results.append(result)

        if not results:
            return None

        # Return highest-risk detection
        results.sort(key=lambda r: r["risk_score"], reverse=True)
        top = results[0]
        top["username"]    = username
        top["user_id"]     = event.get("user_id", "")
        top["department"]  = event.get("department", "")
        top["source_system"] = event.get("source_system", "")
        top["resource"]    = event.get("resource", "")
        top["details"]     = json.dumps(event)
        top["severity"]    = self._score_to_severity(top["risk_score"])
        return top

    # ── Detection methods ──────────────────────────────────────────────────────

    def _check_off_hours(self, event, baseline, ts: datetime) -> dict | None:
        start_h = 8
        end_h   = 18
        if baseline:
            start_h = int(str(baseline.get("typical_login_start", "08:00:00")).split(":")[0])
            end_h   = int(str(baseline.get("typical_login_end",   "18:00:00")).split(":")[0])

        hour = ts.hour
        is_weekend = ts.weekday() >= 5  # Saturday=5, Sunday=6

        if is_weekend or not (start_h <= hour < end_h):
            # How far outside normal hours?
            if is_weekend:
                excess = 1.0
            else:
                excess = max(
                    abs(hour - start_h) / 12,
                    abs(hour - end_h)   / 12,
                )
            risk = min(0.4 + excess * 0.4, 0.95)
            return {
                "event_type": "OFF_HOURS_ACCESS",
                "risk_score": round(risk, 3),
                "description": f"Access at {ts.strftime('%H:%M')} "
                               f"({'weekend' if is_weekend else 'outside business hours'})",
            }
        return None

    def _check_failed_logins(self, event) -> dict | None:
        attempts = event.get("failed_attempts", 0)
        if attempts >= 5:
            risk = min(0.3 + (attempts - 5) * 0.08, 0.95)
            return {
                "event_type": "REPEATED_FAILED_LOGIN",
                "risk_score": round(risk, 3),
                "description": f"{attempts} failed login attempts",
            }
        return None

    def _check_privilege_escalation(self, event) -> dict | None:
        new_role = event.get("new_role", "")
        old_role = event.get("old_role", "")
        sensitive_roles = {"admin", "root", "superuser", "dba", "sysadmin"}
        if any(r in new_role.lower() for r in sensitive_roles):
            risk = 0.80
            if event.get("self_approved"):
                risk = 0.95
            return {
                "event_type": "PRIVILEGE_ESCALATION",
                "risk_score": round(risk, 3),
                "description": f"Role changed: {old_role} → {new_role}",
            }
        return None

    def _check_mass_exfil(self, event, baseline) -> dict | None:
        bytes_xfer = event.get("bytes_transferred", 0)
        mb = bytes_xfer / 1_048_576

        threshold_mb = 500  # default
        if baseline:
            avg_dl = baseline.get("avg_daily_downloads", 10)
            threshold_mb = max(avg_dl * 10, 100)   # 10× normal is suspicious

        if mb > threshold_mb:
            ratio = mb / threshold_mb
            risk  = min(0.55 + (ratio - 1) * 0.15, 0.97)
            return {
                "event_type": "MASS_DATA_EXFIL",
                "risk_score": round(risk, 3),
                "description": f"{mb:.0f} MB transferred ({ratio:.1f}× normal)",
            }
        return None

    def _check_lateral_movement(self, event, baseline) -> dict | None:
        resource = event.get("resource", "")
        normal   = []
        if baseline and baseline.get("normal_resources"):
            raw = baseline["normal_resources"]
            normal = json.loads(raw) if isinstance(raw, str) else raw

        # Heuristic: accessing multiple distinct systems rapidly
        systems_accessed = event.get("distinct_systems_today", 0)
        if systems_accessed > 10 or (normal and resource not in normal):
            risk = 0.60 if systems_accessed > 10 else 0.50
            return {
                "event_type": "LATERAL_MOVEMENT",
                "risk_score": round(risk, 3),
                "description": f"Accessed {systems_accessed} distinct systems; "
                               f"resource '{resource}' outside normal scope",
            }
        return None

    def _check_sensitive_access(self, event) -> dict | None:
        classification = event.get("accessed_classification", "").upper()
        resource       = event.get("resource", "").lower()
        sensitive_kw   = {"confidential", "secret", "restricted", "payroll",
                          "pii", "hr", "password", "credential"}

        is_sensitive = (
            classification in ("CONFIDENTIAL", "SECRET", "RESTRICTED")
            or any(kw in resource for kw in sensitive_kw)
        )
        if is_sensitive:
            risk = 0.55 if classification == "RESTRICTED" else 0.70
            return {
                "event_type": "SENSITIVE_ACCESS",
                "risk_score": round(risk, 3),
                "description": f"Accessed {classification or 'sensitive'} resource: {resource}",
            }
        return None

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _score_to_severity(score: float) -> str:
        if score >= RISK_THRESHOLD_CRITICAL:
            return "CRITICAL"
        if score >= RISK_THRESHOLD_HIGH:
            return "HIGH"
        if score >= RISK_THRESHOLD_MEDIUM:
            return "MEDIUM"
        return "LOW"

    def simulate_events(self, n=20) -> list[dict]:
        """Generate realistic demo insider events for testing."""
        import random
        from datetime import timedelta

        users = [
            {"username": "alice.johnson", "department": "Finance"},
            {"username": "bob.smith",     "department": "IT"},
            {"username": "carol.white",   "department": "HR"},
            {"username": "dave.lee",      "department": "Executive"},
            {"username": "eve.davis",     "department": "Sales"},
        ]
        event_types = [
            "LOGIN", "FILE_ACCESS", "DOWNLOAD", "FAILED_LOGIN",
            "PRIVILEGE_CHANGE", "RESOURCE_ACCESS", "DATA_TRANSFER",
        ]
        events = []
        now = datetime.now()

        for _ in range(n):
            user = random.choice(users)
            evt  = random.choice(event_types)
            ts   = now - timedelta(hours=random.randint(0, 48))

            e = {
                **user,
                "event_type":         evt,
                "timestamp":          ts.isoformat(),
                "source_system":      random.choice(["VPN","AD","FileShare","Email","DB"]),
                "resource":           random.choice([
                    "/finance/payroll.xlsx", "/hr/salaries.csv",
                    "/it/passwords.kdbx", "/shares/confidential/",
                    "/public/reports/", "/sales/pipeline.csv",
                ]),
                "bytes_transferred":  random.randint(0, 2_000_000_000),
                "failed_attempts":    random.randint(0, 15),
                "distinct_systems_today": random.randint(1, 20),
                "accessed_classification": random.choice(
                    ["PUBLIC","RESTRICTED","CONFIDENTIAL","SECRET",""]
                ),
                "new_role":           random.choice(["admin","user","viewer","dba",""]),
                "old_role":           "user",
                "self_approved":      random.random() > 0.8,
            }
            events.append(e)
        return events


# Module-level singleton
insider_detector = InsiderThreatDetector()
