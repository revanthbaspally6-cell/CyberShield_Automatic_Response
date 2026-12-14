# CyberShield PowerShell Launcher
$Host.UI.RawUI.WindowTitle = "CyberShield - Three-Layer Autonomous Cyber Defense"
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "   CyberShield - Three-Layer Autonomous Defense & Honeypots   " -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

Set-Location $PSScriptRoot

$pythonExe = $null

$searchPaths = @(
    "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
    "C:\Users\revan\AppData\Local\Programs\Python\Python312\python.exe",
    "$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe",
    "C:\Program Files\Python3*\python.exe"
)

foreach ($p in $searchPaths) {
    $resolved = Resolve-Path $p -ErrorAction SilentlyContinue
    if ($resolved) {
        $pythonExe = $resolved[-1].Path
        break
    }
}

if (-not $pythonExe) {
    if (Get-Command python -ErrorAction SilentlyContinue) { $pythonExe = "python" }
    elseif (Get-Command py -ErrorAction SilentlyContinue) { $pythonExe = "py" }
}

Write-Host "[*] Detected Python: $pythonExe" -ForegroundColor Green

if (-not (Test-Path ".venv")) {
    Write-Host "[*] Setting up virtual environment..." -ForegroundColor Yellow
    & $pythonExe -m venv .venv
}

if (Test-Path ".venv\Scripts\python.exe") {
    $runPy = ".venv\Scripts\python.exe"
} else {
    $runPy = $pythonExe
}

Write-Host "[*] Checking required packages..." -ForegroundColor Yellow
& $runPy -m pip install -r requirements.txt --quiet

# Ensure Inbound firewall rules
try {
    if (-not (Get-NetFirewallRule -DisplayName "CyberShield_Ports" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "CyberShield_Ports" -Direction Inbound -LocalPort 8000,8088,2121,2323,2222 -Protocol TCP -Action Allow -Profile Any | Out-Null
    }
    Enable-NetFirewallRule -DisplayName "File and Printer Sharing (Echo Request - ICMPv4-In)" -ErrorAction SilentlyContinue | Out-Null
} catch {}

$defIp = & $runPy -c "import app; app.refresh_local_addresses(); print(app.PRIMARY_LOCAL_IP)" 2>$null
if (-not $defIp) { $defIp = "127.0.0.1" }

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "       CYBERSHIELD DEFENSE SERVER IS ONLINE & ACTIVE         " -ForegroundColor Green
Write-Host "==============================================================" -ForegroundColor Green
Write-Host " [*] Dashboard (This Laptop):    http://127.0.0.1:8000" -ForegroundColor Cyan
Write-Host " [*] Target IP for 2nd Laptop:   $defIp" -ForegroundColor Yellow
& $runPy -c "import app; app.print_defense_banner()"
Write-Host ""
Write-Host " [*] TEST FROM 2ND LAPTOP (Srini):" -ForegroundColor Magenta
Write-Host "     1. Browser:  http://$defIp:8000/api/vuln/search?q=' OR 1=1 --"
Write-Host "     2. Python:   python attacker_client.py $defIp"
Write-Host "     3. CMD curl: curl -i `"http://$defIp:8000/api/vuln/search?q=%27%20OR%201=1%20--`""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host ""

Start-Process "http://127.0.0.1:8000"

& $runPy -m uvicorn app:app --host 0.0.0.0 --port 8000
Read-Host "Press Enter to exit..."
