FROM python:3.11-slim

WORKDIR /app

# System dependencies (Scapy needs libpcap)
RUN apt-get update && apt-get install -y \
    libpcap-dev gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Create required dirs
RUN mkdir -p logs models data/cicids2017

EXPOSE 5000 8050

CMD ["python", "run.py"]
