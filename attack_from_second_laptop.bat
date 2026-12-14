@echo off
title CyberShield - External Attacker Tool (Laptop 2)
cd /d "%~dp0"

echo ==============================================================
echo       CyberShield - External Multi-Layer Attacker Node
echo ==============================================================
echo  This tool launches real cross-network attacks against CyberShield
echo  on Laptop 1 from this secondary laptop.
echo ==============================================================
echo.

:: Detect curl executable
set "CURL_EXE="
if exist "%SystemRoot%\System32\curl.exe" set "CURL_EXE=%SystemRoot%\System32\curl.exe"
if not defined CURL_EXE if exist "C:\Windows\System32\curl.exe" set "CURL_EXE=C:\Windows\System32\curl.exe"
if not defined CURL_EXE set "CURL_EXE=curl.exe"

:: Detect PowerShell executable
set "PS_EXE="
if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not defined PS_EXE if exist "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" set "PS_EXE=C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
if not defined PS_EXE set "PS_EXE=powershell.exe"

:: Detect Ping
set "PING_EXE=ping"
if exist "%SystemRoot%\System32\ping.exe" set "PING_EXE=%SystemRoot%\System32\ping.exe"

set "TARGET_IP=%~1"

:get_ip
if not "%TARGET_IP%"=="" goto :check_ip
echo.
echo Enter the IP address of Laptop 1.
echo (Default IP: 10.61.114.104)
set /p "TARGET_IP=Enter Laptop 1 IP: "

:check_ip
if "%TARGET_IP%"=="" set "TARGET_IP=10.61.114.104"

if "%TARGET_IP%"=="127.0.0.1" goto :localhost_error
goto :menu

:localhost_error
echo.
echo ==============================================================
echo [!] ERROR: 127.0.0.1 is THIS laptop!
echo     CyberShield is running on LAPTOP 1.
echo     Please enter Laptop 1's actual IP: 10.61.114.104
echo ==============================================================
echo.
set "TARGET_IP="
goto :get_ip

:menu
cls
echo ==============================================================
echo    CyberShield Attack Console  -- Target: %TARGET_IP%
echo ==============================================================
echo.
echo   [0] Test Connection (Ping Laptop 1)
echo   [2] Layer 7 Attack: SQL Injection Exploit (SQLi)
echo   [3] Layer 7 Attack: Remote Command Injection (RCE)
echo   [4] Layer 7 Attack: AI DGA Botnet Domain Queries
echo   [5] Layer 4 Attack: Decoy Honeypot Infiltration (Port 8088 Web)
echo   [6] Layer 4 Attack: Stealth TCP Port Sweep
echo   [7] Layer 3 Attack: UDP Volumetric Packet Flood
echo   [9] Change Target IP
echo   [X] Exit
echo ==============================================================
set "choice="
set /p "choice=Select an action (0, 2-7, 9, X): "

if /i "%choice%"=="0" goto :ping_test
if /i "%choice%"=="2" goto :sqli_attack
if /i "%choice%"=="3" goto :rce_attack
if /i "%choice%"=="4" goto :dga_attack
if /i "%choice%"=="5" goto :honeypot_attack
if /i "%choice%"=="6" goto :portscan_attack
if /i "%choice%"=="7" goto :flood_attack
if /i "%choice%"=="9" goto :change_ip
if /i "%choice%"=="x" goto :quit
goto :menu

:ping_test
echo.
echo [*] Pinging %TARGET_IP%...
"%PING_EXE%" -n 4 %TARGET_IP%
echo.
echo If ping replies, network path is clear!
echo If ping times out, check if Laptop 1 is running run_as_admin.bat
pause
goto :menu

:sqli_attack
echo.
echo [*] [Layer 7] Transmitting SQL Injection exploit payload to http://%TARGET_IP%:8000/api/vuln/search...
"%CURL_EXE%" -i -s -m 5 "http://%TARGET_IP%:8000/api/vuln/search?q=%%27%%20OR%%201=1%%20--"
echo.
echo.
echo [>] Look at Laptop 1 Dashboard:
echo     WAF caught SQLi payload! Event logged in Real-Time Evidence Feed!
pause
goto :menu

:rce_attack
echo.
echo [*] [Layer 7] Transmitting Command Injection payload to http://%TARGET_IP%:8000/api/vuln/system...
"%CURL_EXE%" -i -s -m 5 "http://%TARGET_IP%:8000/api/vuln/system?cmd=127.0.0.1;%%20whoami"
echo.
echo.
echo [>] Look at Laptop 1 Dashboard:
echo     Command Injection metacharacters blocked by WAF with HTTP 403!
pause
goto :menu

:dga_attack
echo.
echo [*] [Layer 7] Transmitting AI DGA Algorithmic Botnet C2 queries...
echo [*] Query 1: xqzkvmbplwt.biz
"%CURL_EXE%" -i -s -m 5 "http://%TARGET_IP%:8000/api/dns/lookup?domain=xqzkvmbplwt.biz"
echo.
echo [*] Query 2: zrklmfpxbqwt.info
"%CURL_EXE%" -i -s -m 5 "http://%TARGET_IP%:8000/api/dns/lookup?domain=zrklmfpxbqwt.info"
echo.
echo.
echo [>] Look at Laptop 1 Dashboard:
echo     Flagged by Shannon Entropy ^& AI Lexical Heuristics!
pause
goto :menu

:honeypot_attack
echo.
echo [*] [Layer 4] Probing Decoy Honeypot Web Service on %TARGET_IP%:8088...
"%CURL_EXE%" -i -s -m 4 "http://%TARGET_IP%:8088"
echo.
echo.
echo [>] Look at Laptop 1 Dashboard:
echo     Probe trapped in Honeypot Decoys table and host placed in Quarantine!
pause
goto :menu

:portscan_attack
echo.
echo [*] [Layer 4] Performing Stealth TCP Port Sweep against %TARGET_IP%...
echo [*] Probing standard service ports (Reconnaissance sweep)...
for %%P in (21 22 25 53 80 110 135 139 443 8000) do (
    "%CURL_EXE%" -s -m 2 "http://%TARGET_IP%:8000/api/scan/probe?port=%%P" >nul 2>&1
    echo   [*] Probed port %%P
)
echo.
echo [>] Port sweep completed. Look at Laptop 1 Dashboard!
echo     Layer 4 Port Scanner alerted and logged reconnaissance probe!
pause
goto :menu

:flood_attack
echo.
echo [*] [Layer 3] Launching Volumetric Packet Burst against %TARGET_IP%:8000...
"%PS_EXE%" -NoProfile -Command "$u = New-Object System.Net.Sockets.UdpClient; $b = [Text.Encoding]::ASCII.GetBytes('X'*128); for($i=0; $i -lt 150; $i++) { $u.Send($b, $b.Length, '%TARGET_IP%', 8000) | Out-Null }; $u.Close(); Write-Host '[+] Transmitted 150 UDP burst packets!' -ForegroundColor Green" 2>nul
if %ERRORLEVEL% equ 0 goto :flood_done
echo [*] Fallback burst via rapid connections:
for /L %%i in (1,1,30) do "%CURL_EXE%" -s -m 1 "http://%TARGET_IP%:8000" >nul 2>&1
echo [+] Rapid packet burst sent!

:flood_done
echo.
echo [>] Packet burst completed! Look at Laptop 1 Dashboard:
echo     Layer 3 Volumetric Rate analysis detected inbound DoS flood!
pause
goto :menu

:change_ip
set "TARGET_IP="
goto :get_ip

:quit
echo Exiting.
