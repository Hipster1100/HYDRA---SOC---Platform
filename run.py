"""
Main entry point
================
Runs Flask API + new HTML/CSS/JS dashboard.
Static files served from app/static/
Simulator and APScheduler run in background threads.

Usage:
    python run.py
"""
import os
import threading
import time
from dotenv import load_dotenv
from loguru import logger

load_dotenv()

# Configure logging
logger.add("logs/soc_{time:YYYY-MM-DD}.log", rotation="1 day", retention="7 days")

# Import after env is loaded
from app.api.routes import app as flask_app
from app.ml.predictor import predictor
from app.utils.system_control import system_control
from app.utils.db import init_db
from app.utils.correlator import correlation_engine
from app.ingestion import syslog_receiver
from app.ingestion import dns_analyser


def start_scheduler():
    """Start APScheduler — runs FP engine nightly at 02:00."""
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        from apscheduler.triggers.cron import CronTrigger
        from app.ml.fp_engine import run_pattern_analysis

        scheduler = BackgroundScheduler(daemon=True)
        scheduler.add_job(
            run_pattern_analysis,
            trigger=CronTrigger(hour=2, minute=0),
            id="fp_engine_nightly",
            name="FP Pattern Engine (nightly 02:00)",
            replace_existing=True,
        )
        scheduler.start()
        logger.info("APScheduler started — FP engine runs daily at 02:00")
        return scheduler
    except ImportError:
        logger.warning("APScheduler not installed — nightly FP analysis disabled")
        return None
    except Exception as e:
        logger.error(f"Scheduler start failed: {e}")
        return None


if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("   AI Driven SOC Dashboard — Starting")
    logger.info("=" * 60)

    # Initialize Database Schema
    init_db()

    # Pre-load ML models
    predictor.load()

    # Start APScheduler (nightly FP engine)
    scheduler = start_scheduler()

    # Start Correlation Engine (background thread, 30s poll)
    correlation_engine.start()

    # Start Syslog UDP Receiver (Phase 2 Multi-Source Ingestion)
    syslog_receiver.start_daemon()

    # Start DNS Analytics Receiver (Phase 2 Multi-Source Ingestion)
    dns_analyser.start_daemon()

    # Start default mode (Simulator)
    system_control.set_mode("LIVE")

    # Run Flask (serves both API + static dashboard on port 5000)
    port = int(os.getenv("FLASK_PORT", 5000))
    logger.info(f"Dashboard available at: http://localhost:{port}")
    flask_app.run(
        host="0.0.0.0",
        port=port,
        debug=False,
        use_reloader=False,
    )
