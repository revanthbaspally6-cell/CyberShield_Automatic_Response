@echo off
title CyberShield Defense Server
cd /d "%~dp0"

echo ==============================================================
echo       CyberShield - Three-Layer Autonomous Defense
echo ==============================================================
echo.

set "REAL_PY="

:: 1. Check C:\Windows\py.exe (the official launcher installed by python.org)
if exist "C:\Windows\py.exe" (
    set "REAL_PY=C:\Windows\py.exe"
    goto :python_ready
)

:: 2. Check all standard Python installation directories
for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python312\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python313\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python311\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python310\python.exe"
    "C:\Program Files\Python312\python.exe"
    "C:\Program Files\Python313\python.exe"
    "C:\Program Files\Python311\python.exe"
    "C:\Program Files\Python310\python.exe"
    "C:\Python312\python.exe"
    "C:\Python313\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
) do (
    if exist %%P (
        set "REAL_PY=%%~P"
        goto :python_ready
    )
)

:: If we reached here, NO real Python is installed on this computer yet.
echo ==============================================================
echo [!] PYTHON IS NOT INSTALLED YET ON THIS COMPUTER
echo ==============================================================
echo.
echo Please follow these quick steps:
echo.
echo 1. Open your Downloads folder and run:
echo    python-3.12.7-amd64.exe
echo.
echo 2. In the setup window:
echo    Check the box: [x] Add python.exe to PATH
echo    Then click "Install Now".
echo.
echo 3. When setup finishes, come back to this window
echo    and press any key to launch CyberShield!
echo ==============================================================
echo.
pause

:: Re-check after user presses key:
if exist "C:\Windows\py.exe" (
    set "REAL_PY=C:\Windows\py.exe"
    goto :python_ready
)

for %%P in (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python313\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    "%LOCALAPPDATA%\Programs\Python\Python310\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python312\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python313\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python311\python.exe"
    "C:\Users\revan\AppData\Local\Programs\Python\Python310\python.exe"
    "C:\Program Files\Python312\python.exe"
    "C:\Program Files\Python313\python.exe"
    "C:\Program Files\Python311\python.exe"
    "C:\Program Files\Python310\python.exe"
    "C:\Python312\python.exe"
    "C:\Python313\python.exe"
    "C:\Python311\python.exe"
    "C:\Python310\python.exe"
) do (
    if exist %%P (
        set "REAL_PY=%%~P"
        goto :python_ready
    )
)

echo [!] Still not detected. Please make sure the installer finished successfully.
pause
exit /b

:python_ready
set "REAL_PY=%REAL_PY:"=%"
echo [*] Real Python detected: "%REAL_PY%"
echo [*] Starting CyberShield...

if not exist .venv (
    echo [*] Setting up local Python virtual environment
    "%REAL_PY%" -m venv .venv
)

if exist .venv\Scripts\python.exe (
    set "RUN_CMD=.venv\Scripts\python.exe"
) else (
    set "RUN_CMD=%REAL_PY%"
)

echo [*] Checking required libraries: FastAPI, Uvicorn
"%RUN_CMD%" -m pip install -r requirements.txt --quiet

:: Ensure Inbound Ports are open in Windows Firewall across ALL profiles (Public, Private, Domain)
powershell -NoProfile -ExecutionPolicy Bypass -Command "if (-not (Get-NetFirewallRule -DisplayName 'CyberShield_Ports' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName 'CyberShield_Ports' -Direction Inbound -LocalPort 8000,8088,2121,2323,2222 -Protocol TCP -Action Allow -Profile Any | Out-Null }" >nul 2>&1
netsh advfirewall firewall add rule name="CyberShield_Ports" dir=in action=allow protocol=TCP localport=8000,8088,2121,2323,2222 profile=any >nul 2>&1
netsh advfirewall firewall add rule name="CyberShield_UDP_Flood" dir=in action=allow protocol=UDP localport=8000 profile=any >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Enable-NetFirewallRule -DisplayName 'File and Printer Sharing (Echo Request - ICMPv4-In)' -ErrorAction SilentlyContinue" >nul 2>&1

echo.
"%RUN_CMD%" -c "import app; app.print_defense_banner()"
echo.

start "" http://127.0.0.1:8000

"%RUN_CMD%" -m uvicorn app:app --host 0.0.0.0 --port 8000
echo.
echo [!] Server stopped.
pause
