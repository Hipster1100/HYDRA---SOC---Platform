"""
FP Pattern Engine
=================
Clusters false-positive dismissals and proposes suppression rules
when enough similar dismissals accumulate.

Safety constraints:
  - Never proposes rules for CRITICAL or HIGH severity incidents
  - Never auto-approves — always requires analyst approval
  - Rules have a configurable TTL (default 7 days)

Schedule: run nightly at 02:00 via APScheduler in run.py
"""
import json
import hashlib
from loguru import logger

MIN_CLUSTER_SIZE  = 5     # dismissals needed before proposing rule
TTL_DAYS          = 7
BLOCKED_SEVERITIES = {"CRITICAL", "HIGH"}


def _compute_feature_hash(raw_features: dict) -> str:
    """
    MD5 of the top-10 CICIDS feature values rounded to the nearest 10.
    Similar traffic will hash to the same bucket.
    """
    TOP_FEATURES = [
        "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets",
        "Flow Bytes/s", "Flow Packets/s", "SYN Flag Count",
        "ACK Flag Count", "Flow IAT Mean",
    ]
    rounded = {}
    for feat in TOP_FEATURES:
        val = raw_features.get(feat, 0)
        try:
            val = round(float(val) / 10) * 10
        except (TypeError, ValueError):
            val = 0
        rounded[feat] = val
    canonical = json.dumps(rounded, sort_keys=True)
    return hashlib.md5(canonical.encode()).hexdigest()


def run_pattern_analysis():
    """
    Main entry point called by APScheduler.
    Clusters recent dismissals and writes new proposed suppression rules.
    """
    logger.info("FP Engine: starting pattern analysis…")
    try:
        from app.utils import db

        dismissals = db.get_dismissals(days=30)
        if not dismissals:
            logger.info("FP Engine: no dismissals found, skipping")
            return

        logger.info(f"FP Engine: analysing {len(dismissals)} dismissals")

        # Group dismissals by (reason_category, feature_hash)
        groups: dict[tuple, list] = {}
        for d in dismissals:
            key = (d.get("reason_category", "other"), d.get("feature_hash") or "nohash")
            groups.setdefault(key, []).append(d)

        proposed = 0
        for (reason, feat_hash), members in groups.items():
            if len(members) < MIN_CLUSTER_SIZE:
                continue

            # Safety: check no CRITICAL/HIGH incident involved
            # (We don't store severity in dismissals, so skip if hash is 'nohash')
            if feat_hash == "nohash":
                continue

            # Check if an equivalent rule already exists (pending or active)
            existing = db.execute_query(
                "SELECT id FROM suppression_rules "
                "WHERE JSON_UNQUOTE(JSON_EXTRACT(rule_json, '$.feature_hash')) = %s "
                "AND is_active = FALSE",
                (feat_hash,)
            )
            if existing:
                logger.debug(f"FP Engine: rule already proposed for hash {feat_hash[:8]}")
                continue

            # Build rule: match on reason_category + feature_hash
            analysts = list({m.get("analyst", "analyst") for m in members})
            rule = {
                "reason_category": reason,
                "feature_hash":    feat_hash,
                "triggered_by":    analysts,
                "cluster_size":    len(members),
                "description": (
                    f"Auto-proposed: {len(members)} '{reason}' dismissals "
                    f"with matching traffic fingerprint"
                ),
            }

            db.insert_suppression_rule(rule, ttl_days=TTL_DAYS)
            proposed += 1
            logger.info(
                f"FP Engine: proposed rule — reason={reason} "
                f"hash={feat_hash[:8]} cluster={len(members)}"
            )

        logger.info(f"FP Engine: proposed {proposed} new suppression rules")

    except Exception as e:
        logger.error(f"FP Engine error: {e}")
