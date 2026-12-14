#!/bin/sh
set -e

echo "=============================================================="
echo "      CyberShield — Three-Layer Autonomous Cyber Defense"
echo "                 (Docker Linux Environment)"
echo "=============================================================="

# Test if iptables kernel permissions are available
if iptables -L -n >/dev/null 2>&1; then
    echo "[*] Linux kernel iptables detected and operational (CAP_NET_ADMIN active)."
else
    echo "[!] Warning: iptables requires container CAP_NET_ADMIN privilege."
fi

echo "[*] Starting CyberShield Uvicorn server on 0.0.0.0:8000..."
exec uvicorn app:app --host 0.0.0.0 --port 8000
