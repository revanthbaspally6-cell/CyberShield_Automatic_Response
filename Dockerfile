# ==============================================================
# CyberShield — Autonomous Multi-Layer Defense Dockerfile
# ==============================================================
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# Install system utilities: tshark for sniffing, iptables for kernel defense, curl & net-tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    tshark \
    iptables \
    iproute2 \
    net-tools \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code and static dashboard files
COPY . .

# Set permissions
RUN chmod +x docker-entrypoint.sh attacker_client.py

# Expose Defense Dashboard & Decoy Honeypot Ports
# 8000: Web Dashboard, API (TCP) & UDP Flood Trap (UDP)
# 2121: FTP Decoy Trap
# 2323: Telnet Terminal Decoy
# 8088: Web Admin Decoy
# 2222: SSH Decoy Trap
EXPOSE 8000/tcp 8000/udp 2121 2323 8088 2222

ENTRYPOINT ["/app/docker-entrypoint.sh"]
