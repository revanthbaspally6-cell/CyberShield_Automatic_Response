@echo off
title CyberShield Firewall Configuration
cd /d "%~dp0"

net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [*] Requesting Windows Administrator privileges to configure firewall...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/c \"\"%~f0\"\"' -Verb RunAs"
    exit /b
)

echo ==============================================================
echo       Configuring Windows Defender Firewall for CyberShield
echo ==============================================================
echo.

echo [*] Allowing Inbound TCP Ports 8000, 8088, 2121, 2323, 2222 and UDP 8000 across ALL network profiles...
netsh advfirewall firewall delete rule name="CyberShield_Full_Open" >nul 2>&1
netsh advfirewall firewall add rule name="CyberShield_Full_Open" dir=in action=allow protocol=TCP localport=8000,8088,2121,2323,2222 profile=any
netsh advfirewall firewall delete rule name="CyberShield_UDP_Flood" >nul 2>&1
netsh advfirewall firewall add rule name="CyberShield_UDP_Flood" dir=in action=allow protocol=UDP localport=8000 profile=any

echo [*] Enabling Inbound ICMP Ping Echo Request...
netsh advfirewall firewall delete rule name="CyberShield_ICMP_Ping" >nul 2>&1
netsh advfirewall firewall add rule name="CyberShield_ICMP_Ping" dir=in action=allow protocol=ICMPv4 profile=any

powershell -NoProfile -ExecutionPolicy Bypass -Command "New-NetFirewallRule -DisplayName 'CyberShield_PowerShell_Ports' -Direction Inbound -LocalPort 8000,8088,2121,2323,2222 -Protocol TCP -Action Allow -Profile Any -ErrorAction SilentlyContinue" >nul 2>&1

echo.
echo ==============================================================
echo [+] SUCCESS: Inbound Ports 8000, 8088, 2121, 2323, 2222 are OPEN!
echo [+] ICMP Ping is ENABLED!
echo ==============================================================
echo.
pause
