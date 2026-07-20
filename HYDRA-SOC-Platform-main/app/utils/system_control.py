import threading
import os
from loguru import logger
from app.utils.simulator import run as run_sim
from app.utils.live_sniffer import run_sniffer

class SystemControl:
    def __init__(self):
        self.mode = None  # None so set_mode("SIMULATE") on startup actually starts the thread
        self.stop_event = threading.Event()
        self.thread = None

    def set_mode(self, mode):
        if mode == self.mode:
            return
        logger.info(f"System mode changing from {self.mode} to {mode}")
        
        # Stop existing thread
        if self.stop_event:
            self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)
            
        # Ensure UBA is stopped before switching
        try:
            from app.utils.live_uba import stop_uba_agent
            stop_uba_agent()
        except: pass
        
        self.mode = mode
        self.stop_event = threading.Event()
        
        if mode == "SIMULATE":
            self.thread = threading.Thread(target=run_sim, kwargs={"stop_event": self.stop_event}, daemon=True)
            self.thread.start()
        elif mode == "LIVE":
            iface = os.getenv("SNIFFER_INTERFACE", "eth0")
            logger.info(f"Starting LIVE network sniffer on interface: {iface}")
            # Start Sniffer
            self.thread = threading.Thread(target=run_sniffer, kwargs={"interface": iface, "stop_event": self.stop_event}, daemon=True)
            self.thread.start()
            
            # Start UBA Agent (Endpoint Monitoring)
            try:
                from app.utils.live_uba import start_uba_agent, stop_uba_agent
                self.stop_uba = stop_uba_agent # Store for cleanup
                start_uba_agent()
                logger.info("Live UBA Agent successfully integrated into LIVE mode.")
            except Exception as e:
                logger.error(f"Failed to start Live UBA Agent: {e}")
        else:
            self.thread = None
            # Ensure UBA is stopped if it was running
            try:
                from app.utils.live_uba import stop_uba_agent
                stop_uba_agent()
            except: pass
            logger.info("Monitoring paused.")

system_control = SystemControl()
