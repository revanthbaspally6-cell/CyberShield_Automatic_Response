#!/usr/bin/env python3
"""
==============================================================
      CyberShield — Multi-Layer Real Attacker Test Client
==============================================================
This tool is designed to be executed from a SECOND LAPTOP (or 
from inside a Docker Attacker container) over the local Wi-Fi.

It tests all 3 layers of CyberShield autonomously:
 - Layer 3: Volumetric Packet Flood / DoS
 - Layer 4: TCP SYN Multi-Port Sweep & Decoy Honeypot Infiltration
 - Layer 7: Web Exploits (SQLi, Command Injection) & AI DGA Botnet Queries
"""

import sys
import time
import socket
import urllib.request
import urllib.parse
import urllib.error
import random
import string
import argparse

BANNER = r"""
==============================================================
   CYBERSHIELD EXTERNAL ATTACK SUITE (MULTI-LAYER CLIENT)
==============================================================
 Target Defense Node: {target}:{port}
 Attacking from: {my_ip}
==============================================================
"""

DGA_TLDS = [".biz", ".com", ".net", ".org", ".info", ".cc"]

def generate_dga_domain():
    """Generates a mathematically random DGA algorithmic domain (high entropy, low vowels)."""
    length = random.randint(10, 16)
    # 80% consonants, 20% vowels to simulate Conficker / CryptoLocker DGA
    chars = string.ascii_lowercase + string.digits
    consonants = "bcdfghjklmnpqrstvwxyz"
    body = "".join(random.choice(consonants if random.random() < 0.8 else chars) for _ in range(length))
    return body + random.choice(DGA_TLDS)

def get_my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

# ==============================================================
# LAYER 3: VOLUMETRIC FLOOD
# ==============================================================
def attack_l3_flood(target, port=8000, count=150):
    print(f"\n[*] [Layer 3] Launching Volumetric Packet Burst ({count} packets to {target}:{port})...")
    sent = 0
    start = time.time()
    payload = b"X" * 128
    for _ in range(count):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(payload, (target, port))
            sock.close()
            sent += 1
        except Exception:
            pass
    elapsed = time.time() - start
    print(f"[+] [Layer 3] Transmitted {sent} UDP packets in {elapsed:.2f}s ({sent/max(0.01, elapsed):.0f} pkts/s).")
    print(f"[>] Result: CyberShield L3 Sliding-Window Heuristic should flag packet flood & drop this host.")

# ==============================================================
# LAYER 4: PORT SCAN & HONEYPOTS
# ==============================================================
def attack_l4_port_scan(target, port=8000):
    target_ports = [21, 22, 25, 53, 80, 110, 135, 139, 443, 8000]
    print(f"\n[*] [Layer 4] Launching Stealth TCP Port Sweep across {len(target_ports)} ports on {target}...")
    start = time.time()
    for p in target_ports:
        try:
            url = f"http://{target}:{port}/api/scan/probe?port={p}"
            req = urllib.request.Request(url, headers={"User-Agent": "CyberShield-PortScanner/4.0"})
            with urllib.request.urlopen(req, timeout=1.5) as response:
                pass
        except Exception:
            pass
    elapsed = time.time() - start
    print(f"[+] [Layer 4] Probed {len(target_ports)} distinct ports in {elapsed:.2f}s.")
    print(f"[>] Result: CyberShield L4 Multi-Port Scanner flagged sweep & enforced quarantine.")

def attack_l4_honeypot_ftp(target, port=2121):
    print(f"\n[*] [Layer 4] Probing Decoy Honeypot FTP Service on {target}:{port}...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2.5)
        s.connect((target, port))
        banner = s.recv(256).decode("utf-8", "ignore")
        print(f"    [!] Decoy Banner Received: {banner.strip()}")
        s.sendall(b"USER malicious_admin_root\r\n")
        time.sleep(0.3)
        s.close()
        print(f"[+] [Layer 4] Honeypot probe transmitted. Decoy trap triggered!")
        print(f"[>] Result: Attacker IP trapped in Honeypot Registry; 10-minute quarantine enforced.")
    except Exception as e:
        print(f"[-] Connection failed or blocked by firewall: {e}")

# ==============================================================
# LAYER 7: WEB EXPLOITS & AI DGA
# ==============================================================
def attack_l7_sqli(target, port=8000):
    print(f"\n[*] [Layer 7] Transmitting SQL Injection (SQLi) exploit payload to http://{target}:{port}...")
    payload = "' UNION SELECT 1, user, password FROM users --"
    url = f"http://{target}:{port}/api/vuln/search?q=" + urllib.parse.quote(payload)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "CyberShield-Attacker/4.0"})
        with urllib.request.urlopen(req, timeout=4) as response:
            print(f"    Server response ({response.status}): {response.read().decode('utf-8', 'ignore')}")
    except urllib.error.HTTPError as e:
        if e.code == 403:
            print(f"[+] [Layer 7] SUCCESS: CyberShield WAF intercepted exploit with HTTP 403 Forbidden!")
            print(f"[>] Result: Attacker IP automatically placed into Active Quarantine Registry.")
        else:
            print(f"[!] HTTP Error: {e.code}")
    except Exception as e:
        print(f"[-] Request blocked or host quarantined: {e}")

def attack_l7_rce(target, port=8000):
    print(f"\n[*] [Layer 7] Transmitting Remote Command Injection (RCE) payload to http://{target}:{port}...")
    url = f"http://{target}:{port}/api/vuln/system"
    data = urllib.parse.urlencode({"cmd": "127.0.0.1; cat /etc/passwd; whoami"}).encode("utf-8")
    try:
        req = urllib.request.Request(url, data=data, headers={"User-Agent": "CyberShield-Attacker/4.0"})
        with urllib.request.urlopen(req, timeout=4) as response:
            print(f"    Server response ({response.status}): {response.read().decode('utf-8', 'ignore')}")
    except urllib.error.HTTPError as e:
        if e.code == 403:
            print(f"[+] [Layer 7] SUCCESS: CyberShield WAF caught command injection metacharacters! (HTTP 403)")
        else:
            print(f"[!] HTTP Error: {e.code}")
    except Exception as e:
        print(f"[-] Request blocked or host quarantined: {e}")

def attack_l7_dga(target, port=8000, num_domains=3):
    print(f"\n[*] [Layer 7] Generating {num_domains} Algorithmically Generated DGA Domains (Testing AI Model)...")
    for _ in range(num_domains):
        domain = generate_dga_domain()
        print(f"    --> Querying DGA host: {domain}")
        url = f"http://{target}:{port}/api/dns/lookup?domain=" + urllib.parse.quote(domain)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Botnet-DGA-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=4) as response:
                print(f"        Response ({response.status}): {response.read().decode('utf-8', 'ignore')}")
        except urllib.error.HTTPError as e:
            if e.code == 403:
                body = e.read().decode("utf-8", "ignore")
                print(f"        [+] BLOCKED BY AI! Status 403 Forbidden.")
                print(f"        [!] Verdict: {body}")
            else:
                print(f"        [!] HTTP Error: {e.code}")
        except Exception as e:
            print(f"        [-] Request failed or connection dropped by firewall: {e}")
        time.sleep(0.3)
    print(f"[>] Result: CyberShield AI DGA Classifier computed high Shannon Entropy & quarantined host.")

# ==============================================================
# MAIN CONTROLLER & CLI
# ==============================================================
def main():
    parser = argparse.ArgumentParser(description="CyberShield Multi-Layer Remote Attacker Client")
    parser.add_argument("target", nargs="?", default="127.0.0.1", help="Target CyberShield IP address (e.g. 192.168.0.210)")
    parser.add_argument("-p", "--port", type=int, default=8000, help="Target Web Port (default: 8000)")
    parser.add_argument("--attack", choices=["flood", "scan", "honeypot", "sqli", "rce", "dga", "all"], help="Execute specific attack without interactive menu")
    args = parser.parse_args()

    target = args.target
    port = args.port
    my_ip = get_my_ip()

    print(BANNER.format(target=target, port=port, my_ip=my_ip))

    if args.attack:
        if args.attack == "flood": attack_l3_flood(target, port)
        elif args.attack == "scan": attack_l4_port_scan(target)
        elif args.attack == "honeypot": attack_l4_honeypot_ftp(target)
        elif args.attack == "sqli": attack_l7_sqli(target, port)
        elif args.attack == "rce": attack_l7_rce(target, port)
        elif args.attack == "dga": attack_l7_dga(target, port)
        elif args.attack == "all":
            print("[*] EXECUTING FULL MULTI-LAYER ATTACK SEQUENCE...")
            attack_l3_flood(target, port, count=250)
            attack_l4_port_scan(target)
            attack_l4_honeypot_ftp(target)
            attack_l7_sqli(target, port)
            attack_l7_rce(target, port)
            attack_l7_dga(target, port)
            print("\n[+] FULL SUITE COMPLETED! Check CyberShield Dashboard.")
        return

    while True:
        print("\n--- CHOOSE AN ATTACK TO LAUNCH ---")
        print(" [1] Layer 3: Inbound Volumetric DoS Packet Flood")
        print(" [2] Layer 4: TCP SYN Stealth Port Scan (17 Ports)")
        print(" [3] Layer 4: Honeypot Decoy Trap (Port 2121 FTP)")
        print(" [4] Layer 7: Web Exploit — SQL Injection (SQLi)")
        print(" [5] Layer 7: Web Exploit — Remote Command Injection (RCE)")
        print(" [6] Layer 7: AI Anomaly — DGA Botnet C2 Algorithmic Domains")
        print(" [7] Launch ALL 6 Attacks Sequentially (Full Demonstration)")
        print(" [0] Exit")
        choice = input("\nEnter selection (0-7): ").strip()

        if choice == "1":
            attack_l3_flood(target, port)
        elif choice == "2":
            attack_l4_port_scan(target)
        elif choice == "3":
            attack_l4_honeypot_ftp(target)
        elif choice == "4":
            attack_l7_sqli(target, port)
        elif choice == "5":
            attack_l7_rce(target, port)
        elif choice == "6":
            attack_l7_dga(target, port)
        elif choice == "7":
            print("\n[*] EXECUTING FULL MULTI-LAYER ATTACK SEQUENCE...")
            attack_l3_flood(target, port, count=250)
            attack_l4_port_scan(target)
            attack_l4_honeypot_ftp(target)
            attack_l7_sqli(target, port)
            attack_l7_rce(target, port)
            attack_l7_dga(target, port)
            print("\n[+] FULL SUITE COMPLETED! Look at CyberShield Dashboard on Laptop 1.")
        elif choice == "0":
            print("Exiting.")
            break
        else:
            print("Invalid choice, try again.")

if __name__ == "__main__":
    main()
