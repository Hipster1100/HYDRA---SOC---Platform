"""
Core Smoke Tests
================
5 pytest functions covering critical paths:
  1. ML predictor predict()
  2. POST /api/dismiss endpoint
  3. Suppression check logic
  4. GET /api/blast-radius
  5. GET /api/shift-brief

Run: pytest tests/test_core.py -v
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def flask_client():
    """Create a test client for the Flask API."""
    from app.api.routes import app
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


# ── 1. ML Predictor ─────────────────────────────────────────────────────────

def test_predictor_returns_valid_prediction():
    """
    Predictor.predict() must return a dict with required keys.
    Uses demo mode (no real models required) so this always passes.
    """
    from app.ml.predictor import ThreatPredictor
    pred = ThreatPredictor()
    # Force demo mode (models may not be present in test env)
    pred._loaded = False

    # Build a realistic DoS feature vector
    features = {
        "Flow Duration":               50_000,
        "Total Fwd Packets":           3_000,
        "Total Backward Packets":      2,
        "Total Length of Fwd Packets": 150_000,
        "Total Length of Bwd Packets": 80,
        "Flow Bytes/s":                3_000_000,
        "SYN Flag Count":              1000,
        "ACK Flag Count":              0,
        "Flow IAT Mean":               50,
    }

    result = pred.predict(features)

    assert isinstance(result, dict), "predict() must return a dict"
    assert "attack_type" in result,  "must have attack_type"
    assert "severity"    in result,  "must have severity"
    assert "confidence"  in result,  "must have confidence"
    assert isinstance(result["confidence"], float), "confidence must be float"
    assert 0.0 <= result["confidence"] <= 1.0,      "confidence must be in [0,1]"
    assert result["attack_type"] in (
        "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack",
        "Botnet", "Infiltration", "Heartbleed", "BENIGN", "ANOMALY"
    ), f"Unexpected attack_type: {result['attack_type']}"


# ── 2. Dismiss endpoint ──────────────────────────────────────────────────────

def test_dismiss_endpoint(flask_client):
    """
    POST /api/dismiss must return 200 with success=True or a graceful error.
    We patch db calls so no real DB is needed.
    """
    with patch("app.api.routes.db") as mock_db:
        mock_db.execute_query.return_value = [{"raw_features": "{}"}]
        mock_db.insert_dismissal.return_value = 1
        mock_db.update_incident.return_value = None

        payload = {
            "incident_id":     999,
            "reason_category": "known_scanner",
            "free_text":       "Internal Nessus scanner",
            "confidence_rating": "sure_fp",
            "analyst":         "test_analyst",
        }
        rv = flask_client.post(
            "/api/dismiss",
            data=json.dumps(payload),
            content_type="application/json",
        )
        assert rv.status_code == 200, f"Expected 200, got {rv.status_code}"
        data = rv.get_json()
        assert data.get("success") is True, f"Expected success=True, got {data}"


# ── 3. Suppression check logic ───────────────────────────────────────────────

def test_suppression_check():
    """
    check_suppression() should return the rule_id when a matching active rule exists.
    """
    with patch("app.utils.db.get_active_suppression_rules") as mock_rules:
        mock_rules.return_value = [{
            "id": 42,
            "rule_json": json.dumps({
                "attack_type":     "PortScan",
                "reason_category": "known_scanner",
                "feature_hash":    "abc123",
            }),
        }]

        from app.utils import db
        incident = {
            "attack_type":  "PortScan",
            "feature_hash": "abc123",
        }
        rule_id = db.check_suppression(incident)
        assert rule_id == 42, f"Expected rule_id=42, got {rule_id}"


def test_suppression_check_no_match():
    """check_suppression() must return None when no rule matches."""
    with patch("app.utils.db.get_active_suppression_rules") as mock_rules:
        mock_rules.return_value = [{
            "id": 99,
            "rule_json": json.dumps({
                "attack_type":  "DoS",
                "feature_hash": "differenthash",
            }),
        }]

        from app.utils import db
        incident = {"attack_type": "PortScan", "feature_hash": "abc123"}
        result = db.check_suppression(incident)
        assert result is None


# ── 4. Blast radius endpoint ─────────────────────────────────────────────────

def test_blast_radius_endpoint(flask_client):
    """
    GET /api/blast-radius?ip=X must return a structured response.
    Patches DB to avoid needing a real database.
    """
    test_ip = "185.220.101.42"
    mock_rows = [
        {
            "src_ip":     test_ip,
            "dst_ip":     "10.0.0.5",
            "attack_type":"DoS",
            "severity":   "CRITICAL",
            "status":     "NEW",
            "timestamp":  "2026-03-27 01:00:00",
        },
        {
            "src_ip":     test_ip,
            "dst_ip":     "10.0.0.12",
            "attack_type":"DDoS",
            "severity":   "CRITICAL",
            "status":     "RESOLVED",
            "timestamp":  "2026-03-27 02:00:00",
        },
    ]

    with patch("app.api.routes.db") as mock_db:
        mock_db.execute_query.return_value  = mock_rows
        mock_db.is_ip_blocked.return_value  = False

        rv = flask_client.get(f"/api/blast-radius?ip={test_ip}")
        assert rv.status_code == 200, f"Expected 200, got {rv.status_code}"

        data = rv.get_json()
        assert data["ip"]                 == test_ip
        assert "affected_internal_ips"    in data
        assert "active_incident_count"    in data
        assert "attack_types"             in data
        assert data["is_already_blocked"] is False
        assert "10.0.0.5"  in data["affected_internal_ips"]
        assert "10.0.0.12" in data["affected_internal_ips"]
        assert data["active_incident_count"] == 1  # only "NEW" row


# ── 5. Shift brief endpoint ──────────────────────────────────────────────────

def test_shift_brief_endpoint(flask_client):
    """
    GET /api/shift-brief must return a non-empty brief string.
    Uses rule-based fallback (no Groq key in test env).
    """
    with patch("app.utils.shift_brief.collect_shift_data") as mock_collect:
        mock_collect.return_value = {
            "generated_at":      "2026-03-27T02:00:00",
            "shift_hours":       8,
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

        rv = flask_client.get("/api/shift-brief")
        assert rv.status_code == 200, f"Expected 200, got {rv.status_code}"

        data = rv.get_json()
        brief = data.get("brief", "")
        assert isinstance(brief, str) and len(brief) > 50, \
            f"Expected non-empty brief, got: {brief!r}"
        # Should mention key numbers
        assert any(x in brief for x in ["8", "14", "PortScan", "Shift"]), \
            f"Brief doesn't mention expected content: {brief[:100]}"
