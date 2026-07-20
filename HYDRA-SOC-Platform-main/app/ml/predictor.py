"""
ML Predictor
============
Loads trained models and scores incoming network flows.
Used by the Flask API to classify threats in real time.
"""
import json
import numpy as np
import joblib
from pathlib import Path
from loguru import logger
from datetime import datetime

BASE_DIR   = Path(__file__).resolve().parents[2]
MODEL_DIR  = BASE_DIR / "models"

SEVERITY_MAP = {
    "BENIGN":      "LOW",
    "PortScan":    "LOW",
    "WebAttack":   "MEDIUM",
    "BruteForce":  "HIGH",
    "Infiltration":"HIGH",
    "Botnet":      "HIGH",
    "DoS":         "CRITICAL",
    "DDoS":        "CRITICAL",
    "Heartbleed":  "CRITICAL",
    "ANOMALY":     "HIGH",     # Isolation Forest zero-day
}


class ThreatPredictor:
    """Singleton predictor — load models once, predict many times."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._loaded = False
        return cls._instance

    def load(self):
        if self._loaded:
            return
        try:
            self.rf        = joblib.load(MODEL_DIR / "random_forest.pkl")
            self.iso       = joblib.load(MODEL_DIR / "isolation_forest.pkl")
            self.le        = joblib.load(MODEL_DIR / "label_encoder.pkl")
            self.scaler    = joblib.load(MODEL_DIR / "scaler.pkl")
            self.features  = joblib.load(MODEL_DIR / "feature_names.pkl")
            self._loaded   = True
            classes = list(self.le.classes_)
            logger.info(f"ML models loaded — {len(classes)} classes: {classes}")
        except FileNotFoundError:
            logger.warning(
                "Models not found — run: python app/ml/train.py\n"
                "Download CICIDS2017: https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset"
            )
            self._loaded = False

    def predict(self, features: dict) -> dict:
        """
        Predict threat type from a feature dict.
        Returns: { attack_type, severity, confidence, is_anomaly, shap_values }
        """
        if not self._loaded:
            self.load()
        if not self._loaded:
            return self._demo_prediction(features)

        # Build feature vector in correct order
        X = np.array([[features.get(f, 0) for f in self.features]])
        X = np.nan_to_num(X, nan=0, posinf=1e9, neginf=-1e9)
        X_scaled = self.scaler.transform(X)

        # Random Forest prediction
        proba     = self.rf.predict_proba(X_scaled)[0]
        pred_idx  = np.argmax(proba)
        confidence = float(proba[pred_idx])
        attack_type = self.le.inverse_transform([pred_idx])[0]

        # Isolation Forest anomaly score
        iso_score   = float(self.iso.decision_function(X_scaled)[0])
        is_anomaly  = bool(self.iso.predict(X_scaled)[0] == -1)

        # Override with ANOMALY if Isolation Forest fires and RF is unsure
        if is_anomaly and attack_type == "BENIGN" and confidence < 0.7:
            attack_type = "ANOMALY"

        # SHAP values (fast TreeExplainer)
        shap_vals = self._get_shap(X_scaled, pred_idx)

        return {
            "attack_type":  attack_type,
            "severity":     SEVERITY_MAP.get(attack_type, "MEDIUM"),
            "confidence":   round(confidence, 4),
            "is_anomaly":   is_anomaly,
            "iso_score":    round(iso_score, 4),
            "shap_values":  json.dumps(shap_vals),
        }

    def _get_shap(self, X_scaled, pred_idx: int) -> dict:
        """Return top-5 SHAP feature importances."""
        try:
            import shap
            explainer = shap.TreeExplainer(self.rf)
            vals = explainer.shap_values(X_scaled)
            if isinstance(vals, list):
                class_shap = vals[pred_idx][0]
            elif isinstance(vals, np.ndarray) and len(vals.shape) == 3:
                class_shap = vals[0, :, pred_idx]
            else:
                class_shap = vals[0]
                
            top5_idx = np.argsort(np.abs(class_shap))[-5:][::-1]
            return {
                self.features[i]: round(float(class_shap[i]), 4)
                for i in top5_idx
            }
        except Exception:
            return {}

    def _demo_prediction(self, features: dict) -> dict:
        """Fallback when models are not trained yet (for UI demo)."""
        import random
        attacks = ["DoS","DDoS","PortScan","BruteForce","WebAttack","Botnet","BENIGN"]
        weights = [0.05, 0.05, 0.10, 0.10, 0.05, 0.05, 0.60]
        attack  = random.choices(attacks, weights=weights)[0]
        return {
            "attack_type":  attack,
            "severity":     SEVERITY_MAP.get(attack, "LOW"),
            "confidence":   round(random.uniform(0.75, 0.99), 4),
            "is_anomaly":   False,
            "iso_score":    round(random.uniform(-0.2, 0.2), 4),
            "shap_values":  json.dumps({}),
        }


    def model_info(self) -> dict:
        """
        Return model metadata from the training report.
        Used by /api/ml/info and the dashboard header badge.
        """
        report_path = MODEL_DIR / "training_report.json"
        if report_path.exists():
            try:
                with open(report_path) as f:
                    data = json.load(f)
                data["trained"] = True
                return data
            except Exception:
                pass

        # Fallback: models exist but no report
        if self._loaded:
            return {
                "trained":    True,
                "accuracy":   None,
                "trained_at": None,
                "classes":    list(self.le.classes_) if hasattr(self, "le") else [],
                "samples":    None,
            }

        return {
            "trained":    False,
            "accuracy":   None,
            "trained_at": None,
            "classes":    [],
            "samples":    None,
        }


# Module-level singleton
predictor = ThreatPredictor()
