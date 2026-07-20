# AI-Powered SOC — Final Year Project

## Quick Start (Windows)

### Prerequisites
1. Install Python 3.11: https://python.org
2. Install Docker Desktop: https://docker.com/products/docker-desktop
3. Install MySQL 8.0: https://dev.mysql.com/downloads/installer/
4. Install Git: https://git-scm.com

### Setup Steps
```bash
# 1. Clone / open project folder
cd soc_project

# 2. Create virtual environment
python -m venv venv
venv\Scripts\activate        # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy and fill in your API keys
copy .env.example .env
# Edit .env with Notepad

# 5. Set up database
mysql -u root -p < sql/schema.sql

# 6. Train ML models (one time, ~5 minutes)
python app/ml/train.py

# 7. Run the app
python run.py
```

Open browser: http://localhost:8050

## Project Structure
```
soc_project/
├── app/
│   ├── ml/          # Machine learning models
│   ├── api/         # Flask REST API
│   ├── dashboard/   # Plotly Dash UI
│   └── utils/       # Helpers, threat intel
├── data/            # CICIDS2017 dataset (download separately)
├── models/          # Saved ML model files
├── sql/             # Database schema
├── docker/          # Docker config
├── tests/           # Unit tests
├── run.py           # App entry point
└── requirements.txt
```

## API Keys needed (all free tier)
- GROQ_API_KEY      → https://console.groq.com
- ABUSEIPDB_KEY     → https://www.abuseipdb.com/account/api
- VIRUSTOTAL_KEY    → https://www.virustotal.com/gui/my-apikey
- IPINFO_TOKEN      → https://ipinfo.io/account/token

## Dataset
Download CICIDS2017 from: https://www.unb.ca/cic/datasets/ids-2017.html
Place CSV files in: data/cicids2017/
