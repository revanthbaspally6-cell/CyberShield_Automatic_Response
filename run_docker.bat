@echo off
title CyberShield Docker Environment Launcher
cd /d "%~dp0"

echo ==============================================================
echo       CyberShield — Docker Multi-Node Cyber Range
echo ==============================================================
echo.

where docker >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [!] DOCKER IS NOT INSTALLED OR NOT RUNNING ON THIS COMPUTER.
    echo.
    echo Please install Docker Desktop from:
    echo https://www.docker.com/products/docker-desktop/
    echo.
    echo Make sure Docker Desktop is started before running this script.
    echo.
    pause
    exit /b 1
)

echo [*] Starting CyberShield Defender and Attacker containers...
echo.
docker compose up -d --build

if %ERRORLEVEL% equ 0 (
    echo.
    echo ==============================================================
    echo [✔] CYBERSHIELD DOCKER ENVIRONMENT IS RUNNING!
    echo ==============================================================
    echo.
    echo 1. Open Dashboard in your browser:
    echo    http://localhost:8000
    echo.
    echo 2. To launch an attack from the Docker Attacker Container:
    echo    docker exec -it cybershield-attacker python attacker_client.py 172.28.0.10
    echo.
    echo 3. To stop the Docker containers when done:
    echo    docker compose down
    echo ==============================================================
) else (
    echo.
    echo [!] Failed to start Docker containers. Make sure Docker Desktop is running.
)

echo.
pause
