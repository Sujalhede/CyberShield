FROM python:3.12-slim

WORKDIR /app

# Install system dependencies required for scapy, libpcap, and building python packages
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    gcc \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend code
COPY . .

# Expose port
EXPOSE 8000

# Start Uvicorn
# State is currently process-local; run one worker until logs, blocks, and the
# WebSocket fan-out move to shared PostgreSQL/Redis services.
CMD ["gunicorn", "main:app", "--workers", "1", "--worker-class", "uvicorn.workers.UvicornWorker", "--bind", "0.0.0.0:8000"]
