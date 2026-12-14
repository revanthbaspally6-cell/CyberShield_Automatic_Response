@echo off
:: Automatically elevate to Administrator via Windows UAC
net session >nul 2>&1
if %ERRORLEVEL% equ 0 (
    goto :run_app
) else (
    echo [*] Requesting Windows Administrator privileges...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process cmd -ArgumentList '/k \"\"%~dp0run.bat\"\"' -Verb RunAs"
    exit /b
)

:run_app
call "%~dp0run.bat"


