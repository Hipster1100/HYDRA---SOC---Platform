.\venv\Scripts\activate
pip install -r requirements.txt
python run.py
# Comprehensive Project Abstract: AI-Driven Security Operations Center (SOC)

## 1. Introduction and Objectives
The **AI-Driven Security Operations Center** is a modern, autonomous enterprise cybersecurity dashboard designed to combat the fundamental limitations of traditional reactive Security Information and Event Management (SIEM) systems. Legacy SOCs suffer from severe alert fatigue, relying heavily on signature-based detection that consistently fails against zero-day exploits and behavioral lateral movements. 

The primary objective of this project is to create a dynamic, self-learning defense ecosystem. By heavily exploiting contemporary Machine Learning (ML), User Behavior Analytics (UBA), and Generative Large Language Models (LLMs), the platform predicts attacker footholds, automates context generation, natively integrates network sniffing, and rapidly contains host compromises—all executed within highly polished, zero-latency visualizations.

---

## 2. Technology Stack
The platform is built on a highly modular and distributed enterprise software stack:

### Frontend Technologies
*   **Structure & Style:** HTML5, Custom Vanilla CSS designed with a modern dark-mode "glassmorphism" aesthetic, delivering premium User Experience (UX).
*   **Logic & State Management:** Vanilla ES6 JavaScript featuring asynchronous polling, decoupled state variables, and zero-latency UI re-rendering.
*   **Visualizations:** `Chart.js` for dynamic charting (Doughnut charts for Attack Distributions) and micro-animations for real-time metric counters.

### Backend Infrastructure
*   **API Framework:** **Flask** (Python 3.x) serves as the core REST API and static file web server.
*   **Database:** Relational **MySQL** (using `mysql-connector` with Connection Pooling) to maintain ACID-compliant audit logs of incidents, insider events, and system actions.
*   **Task Scheduling:** **APScheduler** manages background cron jobs, notably the nocturnal False Positive pattern analysis engine.
*   **Concurrency:** Python Core `threading` to run the active network sniffing nodes independent of the asynchronous API requests.

### Machine Learning & Data Processing
*   **Network Packet Capture:** **Scapy** bindings directly connected to Windows Npcap/WinPcap kernel adapters.
*   **Flow Extraction:** Modified **CICFlowMeter** used to convert raw hex packet strings into multidimensional behavioral features.
*   **AI Models:**
    *   **Scikit-Learn (Random Forest/XGBoost):** Pre-trained threat classifiers loaded natively for localized network inference.
    *   **SHAP (Shapley Additive exPlanations):** Explainable AI module integrated to mathematical weight the impact of individual packet features.
    *   **Llama-3 (Groq Compute):** Off-site inferencing via the Groq SDK to power the conversational AI Co-Pilot and Analyst narratives.

---

## 3. Operational Workflow
The SOC Dashboard executes a rigid, high-performance sequential workflow the moment an anomaly is detected on the network.

1.  **Ingestion:** The background daemon (`live_sniffer.py`) binds to the active network interface and passively watches packets continuously.
2.  **Feature Extraction:** Upon identifying a completed TCP/UDP flow (e.g., via FIN/RST flags), the system strips the raw payload and extracts 56 distinct deterministic features (Packet Lengths, TCP Flags, Inter-Arrival Times, Active/Idle phases).
3.  **ML Inference:** The 56 numerical features are passed instantaneously to the Random Forest model (`predictor.py`). The model assigns an `attack_type` (e.g., DDoS, PortScan, Infiltration, BENIGN) and a statistical `confidence` ratio.
4.  **Enrichment:** If classified as an attack, the platform correlates the external Source IP against Threat Intelligence modules (Geolocation, AbuseIPDB, ISP resolving).
5.  **Predictive Projection:** The Crystal Ball engine evaluates the incident and queries the MITRE ATT&CK framework dataset, establishing Stochastic Probabilities of what the attacker is attempting to execute next within the network boundary.
6.  **AI Orchestration:** The Llama-3 Generative AI intercepts the compiled structured data and writes an executive "Incident Narrative" summarizing the objective risk posture for immediate human comprehension.
7.  **Database Commit:** The fully synthesized incident is stored physically within the MySQL database.
8.  **UI Instantiation:** Through the frontend polling loop, the dashboard immediately plays a sonic alert, increments the Critical Status Badge, and instantly pushes the incident to the top of the Live Feed for the analyst.

---

## 4. Key Engines and Capabilities

### A. The "Crystal Ball" Forecasting Engine
Unlike traditional SIEMs which document a breach post-mortem, the Crystal Ball focuses on telemetry projection. By applying transition probabilities against the MITRE ATT&CK kill-chain matrices, it visualizes the attacker's trajectory and explicitly highlights local subnet Internal IPs heavily targeted as "Crown Jewels" (High-Value Assets), demanding immediate isolation.

### B. User Behavior Analytics (UBA) & Insider Threat Matrices
External packets represent only half the threat landscape. The internal UBA engine builds strict statistical baselines for specific Active Directory endpoints. Monitoring real disk I/O and process activities, the system processes deviations such as:
*   **Off-Hours Access** (e.g., user attempting remote RDP connections outside business hours).
*   **Mass Data Exfiltration** (Transferring +10x the standard threshold baseline of bytes in a single session).
*   **Lateral Movement & Privilege Escalation** (Execution of blacklisted tools or mapping subnets).
These behaviors are assigned weighted Risk Percentages (0% - 100%) and routed uniquely into the "Insider Threat Intelligence" tab.

### C. Self-Learning False Positive Suppression
Acknowledging that ML can hallucinate or flag authorized internal scanners/developer traffic, the Self-Learning engine tracks analyst interactions. If an analyst flags an active threat as a "Sure False Positive," the backend executes logic to generate mathematical filters targeting the unique SHAP hashes of that incident, preventing identical behaviors from alerting the SOC in the future.

### D. Autonomous Co-Pilot Intelligence
Powered via the extreme low-latency processing of the **Groq API**, the SOC features an embedded conversational Llama-3 Chatbot. This Co-Pilot possesses direct backend reading privileges into the MySQL server. An analyst can command it to *"Generate a Shift Brief"* or *"What is the threat origin of incident 152?"*, and the AI will dynamically parse the SQL databases to provide localized, real-time procedural responses and historical summaries.

### F. Explainable AI (XAI) for Forensic Accountability
To address the "black box" nature of traditional machine learning, the platform integrates **SHAP (Shapley Additive exPlanations)**. For every detected threat, the dashboard explicitly visualizes the mathematical weighs of the top contributing features (e.g., *'ACK Flag Count'* vs *'Flow Duration'*). This provides deep forensic accountability, allowing an analyst to understand exactly *why* the AI flagged an event before taking containment action.

---

## 5. Security Posture and Conclusion
The AI-Driven SOC Dashboard transforms the philosophy of endpoint security administration. Through an incredibly aggressive consolidation of Predictive Flow Analysis, advanced ML diagnostics, and local Autonomous Self-Healing principles, it aggressively truncates the average **Mean Time To Detect (MTTD)** from hours to literally milliseconds. By equipping security analysts with an intuitively layered and automated Command Center, a single operator can now confidently triangulate and remediate threats exponentially faster than entire legacy security teams.
