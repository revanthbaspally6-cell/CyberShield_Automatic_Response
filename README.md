# CyberShield — Autonomous Three-Layer Cyber Defense & Honeypot Framework

**CyberShield** is a real-time, multi-layer Intrusion Detection and Autonomous Active Response Framework (IDS/IPS). It inspects live network traffic across **three OSI layers** (Network, Transport, and Application), deploys **Active Multi-Port Deceptive Honeypots**, runs an in-line **AI Domain Generation Algorithm (DGA) Classifier**, protects web endpoints with an embedded **Web Application Firewall (WAF)**, and executes **autonomous kernel-level quarantine** (`netsh advfirewall` on Windows, `iptables` on Linux/Docker).

---

## Key Features

- **Three-Layer Correlation (L3 / L4 / L7):** Unifies volumetric packet rate monitoring, transport-layer port scan tracking, deceptive traps, web exploit filtering, and DNS threat intelligence in one engine.
- **Autonomous Kernel Quarantine:** Immediately blocks verified hostile IPs at the OS firewall boundary with a configurable **10-minute TTL** and automated background expiry cleanup.
- **Smart Subnet & Host Protection:** Dynamically resolves local interface IPs (`LOCAL_IPS`), loopback (`127.0.0.1`, `::1`), and default gateway routers (`GATEWAY_IPS`) to prevent accidental self-lockout while actively defending against LAN/Wi-Fi and external attackers.
- **Active Multi-Port Honeypots:** Concurrent decoy socket listeners on **FTP (2121)**, **Telnet (2323)**, **Web Admin (8088)**, and **SSH (2222)** trap reconnaissance probes with **0% false positives**.
- **AI DGA Botnet Classifier (`DGAClassifier`):** Evaluates DNS domain queries using **Shannon Information Entropy** ($H(X)$), vowel-to-consonant deficit ratios, and consecutive consonant clustering to block botnet/ransomware Command & Control (C2) domains completely offline.
- **Dual-Mode Evaluation:**
  1. **Physical Two-Laptop Hardware Demo** over Wi-Fi/LAN using [`attack_from_second_laptop.bat`](attack_from_second_laptop.bat) or manual `curl` / PowerShell commands.
  2. **Containerized Docker Cyber Range** (`cybershield-defender` + `cybershield-attacker` on `172.28.0.0/16`) using Linux kernel `iptables`.

---

## Three-Layer Architecture

```text
                       [ LIVE NETWORK TRAFFIC / WI-FI ADAPTER ]
                                          │
          ┌───────────────────────────────┼───────────────────────────────┐
          ▼                               ▼                               ▼
LAYER 3: NETWORK LAYER         LAYER 4: TRANSPORT LAYER        LAYER 7: APPLICATION LAYER
┌───────────────────────────┐  ┌───────────────────────────┐  ┌───────────────────────────┐
│ • Directional Filtering   │  │ • TCP SYN Sweep Detection │  │ • Embedded WAF (SQLi,     │
│ • Volumetric DoS/Flood    │  │   (>= 5 ports / 15s)      │  │   Command Injection, XSS, │
│   (>= 100 pkts / 10s)     │  │ • SYN Flood (>= 20 / 10s) │  │   Path Traversal)         │
│ • UDP Flood Listener      │  │ • Sensitive Port Watch    │  │ • AI DGA Botnet Classifier│
│ • Local IP & Gateway      │  │   (23, 445, 3389, 1433,   │  │   (Shannon Entropy +      │
│   Auto-Whitelist          │  │    3306)                  │  │    Lexical Heuristics)    │
│                           │  │ • Active Decoy Honeypots  │  │ • Web Honeytrap Routes    │
│                           │  │   (2121, 2323, 8088, 2222)│  │   (/admin, /.env, etc.)   │
└─────────────┬─────────────┘  └─────────────┬─────────────┘  └─────────────┬─────────────┘
              │                              │                              │
              └──────────────────────────────┼──────────────────────────────┘
                                             ▼
                        [ AUTONOMOUS ACTIVE DEFENSE ENGINE ]
                         • Windows Defender Firewall (`netsh`)
                         • Linux Kernel Netfilter (`iptables`)
                         • Instant Quarantine (10-min TTL + Auto-Expiry)
                         • SQLite3 Audit Trail (`cybershield.db`)
                         • Real-Time Web Operations Console (`:8000`)
```

---

## Layer Breakdown & Detection Logic

### Layer 3 — Network Layer
- **Directional Inbound Analysis:** Filters traffic using `LOCAL_IPS` so outbound host browsing is never misclassified as an inbound flood.
- **Volumetric Flood / DoS Detection:** Tracks per-source packet queues in a 10-second sliding window (default burst threshold: `100` packets) via TShark capture and an active UDP flood listener on port `8000`.

### Layer 4 — Transport Layer & Honeypots
- **Stealth TCP Port Scan Detection:** Tracks unique destination ports probed per source IP over a 15-second rolling window (threshold: `5` distinct ports) via TShark SYN flag analysis and `/api/scan/probe`.
- **TCP SYN Flood Defense:** Detects rapid half-open SYN bursts (`>= 20` SYNs in 10 seconds).
- **Active Multi-Port Honeypot Subsystem:**
  - `2121`: **FTP Decoy Trap** (`ProFTPD 1.3.5` banner)
  - `2323`: **Telnet Terminal Decoy** (`Ubuntu 22.04.2 LTS` login banner)
  - `8088`: **Web Admin Console Trap** (`Restricted Corporate Admin Portal`)
  - `2222`: **SSH Shell Decoy** (`OpenSSH_8.9p1` banner)

### Layer 7 — Application Layer (WAF & AI DGA)
- **Embedded Web Application Firewall (WAF):** Inspects URI paths, query parameters, and request bodies on `/lab/`, `/api/vuln/`, and `/vuln/` for **Command Injection**, **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)**, and **Path Traversal**, returning `HTTP 403 Forbidden` and quarantining the source IP.
- **Web Honeytrap Decoys:** Requests to `/admin`, `/wp-login.php`, `/.env`, `/config.json`, `/phpmyadmin`, or `/api/v1/auth/keys` immediately trigger `CRITICAL` alerts and quarantine.
- **AI DGA Botnet Classifier (`DGAClassifier`):** Computes **Shannon Information Entropy** ($H(X) = -\sum p(x) \log_2 p(x)$), vowel ratio, consecutive consonant clusters, and string length on domain names (`/api/dns/lookup` & live DNS queries) to flag algorithmically generated C2 domains.

---

## Project Structure

```text
CyberShield_Automatic_Response/
├── app.py                          # FastAPI backend, TShark ingestion, L3/L4/L7 engines, Honeypots, WAF, AI DGA, Netsh/iptables
├── static/
│   └── index.html                  # Real-Time SOC Dashboard, Lab Proof Viewer, Quarantine Registry & Forensics Modal
├── attack_from_second_laptop.bat   # Interactive attacker console for Windows 2-laptop demo
├── attacker_client.py              # Cross-platform Python CLI attacker suite (used in LAN or Docker)
├── run_as_admin.bat                # UAC elevation wrapper to start CyberShield with Windows Firewall permissions
├── run.bat                         # Environment setup, firewall port rules, and Uvicorn launcher
├── allow_firewall.bat              # Opens TCP 8000, 8088, 2121, 2323, 2222, UDP 8000, and ICMP Ping
├── start.ps1                       # PowerShell helper launcher
├── Dockerfile                      # Container definition (Python 3.12-slim + tshark + iptables)
├── docker-compose.yml              # Two-node virtual cyber range (defender 172.28.0.10 & attacker 172.28.0.50)
├── docker-entrypoint.sh            # Container startup & CAP_NET_ADMIN check
├── run_docker.bat                  # One-click Docker Cyber Range launcher
└── requirements.txt                # Python dependencies (FastAPI, Uvicorn, python-multipart)
```

---

## Quick Start

### Option A: Native Windows (Two-Laptop Live Hardware Demo)

#### Prerequisites
1. **Windows 10 / 11**
2. **Python 3.10+** (installed with *"Add python.exe to PATH"*)
3. **Wireshark with Npcap** (installed at `C:\Program Files\Wireshark\tshark.exe` for live adapter sniffing)
4. Connect both laptops to the **same Wi-Fi network / mobile hotspot** *(note: public/campus Wi-Fi often enables AP Client Isolation; a mobile hotspot works reliably)*.

#### 1. Start Defender Node (Laptop 1)
1. Right-click **`run_as_admin.bat`** and select **Run as administrator** *(required for Windows Defender Firewall `netsh` enforcement)*.
2. Note the target LAN IP printed in the console banner (e.g., `10.61.114.104`).
3. The dashboard opens automatically at **`http://127.0.0.1:8000`**.

#### 2. Launch Attacks from Attacker Node (Laptop 2)
Copy **`attack_from_second_laptop.bat`** (or **`attacker_client.py`**) to Laptop 2, run it, and enter Laptop 1's IP address:

| Menu Option | Layer | Attack Vector | Expected Result on Dashboard |
| :---: | :---: | :--- | :--- |
| **`[0]`** | Network | Ping Connectivity Test | Verifies ICMP path before attack & shows 100% packet loss after kernel block |
| **`[2]`** | Layer 7 | SQL Injection (`' OR 1=1 --`) | WAF returns `HTTP 403 Forbidden`; host quarantined |
| **`[3]`** | Layer 7 | Remote Command Injection (`; whoami`) | WAF intercepts shell metacharacters; host quarantined |
| **`[4]`** | Layer 7 | AI DGA Botnet Domain Queries | `DGAClassifier` computes high Shannon Entropy; C2 blocked |
| **`[5]`** | Layer 4 | Decoy Honeypot Probe (`Port 8088`) | Payload logged in Honeypot table; `CRITICAL` quarantine |
| **`[6]`** | Layer 4 | Stealth TCP Port Sweep (10 ports) | `TCP Port Scan Reconnaissance Detected`; host quarantined |
| **`[7]`** | Layer 3 | UDP Volumetric Packet Flood (`150` pkts) | `Inbound Packet Flood / DoS Detected`; host quarantined |

> **Tip:** Click the **`Release`** button in the **Active Quarantined Hosts** table on Laptop 1 between tests to unquarantine Laptop 2 before the next demonstration.

#### Manual Terminal / Browser Attacks (Without the Menu)
You can also execute attacks directly from Chrome, Edge, CMD, or PowerShell on Laptop 2 (replace `<TARGET_IP>` with Laptop 1's IP):

```cmd
:: SQL Injection (Browser or CMD)
curl -i "http://<TARGET_IP>:8000/api/vuln/search?q=' OR 1=1 --"

:: Command Injection (CMD)
curl -i "http://<TARGET_IP>:8000/api/vuln/system?cmd=127.0.0.1; whoami"

:: AI DGA Botnet Query (CMD)
curl -i "http://<TARGET_IP>:8000/api/dns/lookup?domain=xqzkvmbplwt.biz"

:: Honeypot Trap (Browser or CMD)
curl -i "http://<TARGET_IP>:8088"
```

```powershell
# PowerShell: Layer 4 Port Sweep
21,22,25,53,80,110,135,139,443,8000 | ForEach-Object { curl.exe -s -m 1 "http://<TARGET_IP>:8000/api/scan/probe?port=$_" }

# PowerShell: Layer 3 UDP Volumetric Flood
$u = New-Object System.Net.Sockets.UdpClient; $b = [Text.Encoding]::ASCII.GetBytes('X'*128); 1..150 | ForEach-Object { $u.Send($b, $b.Length, '<TARGET_IP>', 8000) }
```

---

### Option B: Docker Multi-Node Cyber Range (Single-Machine Demo)

If you want to run both Defender and Attacker nodes on a single machine using Linux kernel `iptables`:

1. Ensure **Docker Desktop** is installed and running.
2. Double-click **`run_docker.bat`** or run:
   ```cmd
   docker compose up -d --build
   ```
3. Open **`http://localhost:8000`** in your browser.
4. Launch cross-container attacks from the attacker container (`172.28.0.50`) against the defender (`172.28.0.10`):
   ```cmd
   docker exec -it cybershield-attacker python attacker_client.py 172.28.0.10
   ```
5. Stop and clean up containers when finished:
   ```cmd
   docker compose down
   ```

---

## Audit Trail & Forensic Evidence

All detections, preventions, firewall actions, and configuration events are persisted locally in SQLite (`cybershield.db`). Use the dashboard to:
- Click any alert card to inspect **deep forensic packet evidence**.
- Export complete incident logs via **Export Log (JSON)**.
- Clear the session and purge active firewall blocks via **Reset Session**.
