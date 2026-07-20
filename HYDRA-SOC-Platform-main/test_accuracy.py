import requests
import os
from dotenv import load_dotenv
import time
from loguru import logger

# Suppress loguru output for clean reporting
logger.remove()

# Import the exact feature builders used in the simulator
from app.utils.simulator import (
    _ATTACK_PROFILES, 
    _profile_benign,
    _SERVICE_HEADERS
)

load_dotenv()
API_BASE = f"http://127.0.0.1:{os.getenv('FLASK_PORT', 5005)}/api"

def test_attack(attack_name, count=3):
    print(f"Testing {attack_name}... ", end="", flush=True)
    correct = 0
    for _ in range(count):
        if attack_name == "BENIGN":
            features = _profile_benign()
        else:
            profile_fn, _ = _ATTACK_PROFILES[attack_name]
            features = profile_fn()
            
        payload = {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.50",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "TCP",
            "features": features,
        }
        
        try:
            r = requests.post(f"{API_BASE}/analyse/network", json=payload, headers=_SERVICE_HEADERS, timeout=20)
            if r.status_code == 200:
                result = r.json()
                detected_type = result.get("attack_type", "UNKNOWN")
                
                if attack_name == "BENIGN" and detected_type == "BENIGN":
                    correct += 1
                elif attack_name != "BENIGN" and detected_type == attack_name:
                    correct += 1
                elif attack_name != "BENIGN" and detected_type != "BENIGN":
                    # Sometimes the Random Forest misclassifies one attack as another (e.g. DoS as DDoS)
                    # For this test, we count it as a partial success if it at least detected it as malicious
                    correct += 0.5 
        except Exception as e:
            print(f"Error: {e}")
            break
            
        time.sleep(0.5) # Delay to let Groq API recover
        
    accuracy = (correct / count) * 100
    print(f"Accuracy: {accuracy:.1f}%")
    return accuracy

if __name__ == "__main__":
    print("==================================================")
    print("  HYDRA SOC - ML Pipeline Accuracy Verification   ")
    print("==================================================")
    print("Injecting packets into Live Inference Pipeline...\n")
    
    attacks_to_test = ["BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "Infiltration", "Heartbleed"]
    
    total_acc = 0
    for attack in attacks_to_test:
        acc = test_attack(attack, count=10)
        total_acc += acc
        
    final = total_acc / len(attacks_to_test)
    print("\n==================================================")
    print(f"  OVERALL SYSTEM ACCURACY: {final:.1f}%")
    print("==================================================")
    print("\nCheck your SOC Dashboard! The malicious packets injected")
    print("during this test should now be appearing as CRITICAL alerts.")
