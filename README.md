# 🔍 Network Reconnaissance Tool

A Python-based network scanning and threat triage tool built on top of **Nmap**, designed to automate host discovery, port enumeration, service fingerprinting, OS detection, and basic vulnerability assessment.

> ⚠️ **Legal Disclaimer:** Only use this tool on networks and systems you own or have explicit written permission to test. Unauthorized scanning is illegal.

---

## Features

- **Basic Scan** — Top 1000 ports, service version detection (`-sV`)
- **OS Detection** — OS fingerprinting via Nmap (`-O`)
- **Vulnerability Scan** — NSE script-based vuln detection (`--script vuln`)
- **Stealth Scan** — SYN scan to reduce detection footprint (`-sS`, requires root)
- **Risk Classification** — Rule-based triage: HIGH / MEDIUM / LOW / INFO per open port
- **JSON Export** — Save structured results for further analysis
- Clean terminal report with port table and vulnerability highlights

---

## Installation

```bash
# Clone the repo
git clone https://github.com/NCHAKRADHAR-SINGH1/network-recon-tool
cd network-recon-tool

# Install dependencies
pip install python-nmap

# Make sure nmap is installed
sudo apt install nmap       # Kali / Debian / Ubuntu
```

---

## Usage

```bash
# Basic scan (top 1000 ports + service versions)
python3 scanner.py -t 192.168.1.1 -s basic

# Scan entire subnet
python3 scanner.py -t 192.168.1.0/24 -s basic

# OS detection
python3 scanner.py -t 192.168.1.1 -s os

# Vulnerability scan (NSE scripts)
python3 scanner.py -t 192.168.1.1 -s vuln

# Stealth SYN scan (requires sudo)
sudo python3 scanner.py -t 192.168.1.1 -s stealth

# Save output as JSON
python3 scanner.py -t 192.168.1.1 -s basic --json
```

---

## Sample Output

```
=================================================================
  NETWORK RECON REPORT
  Target  : 192.168.1.1
  Scan    : BASIC
  Time    : 2026-05-07 14:32:01
=================================================================

[HOST] 192.168.1.1  (router.local)  — UP

  OS Detection:
    • Linux 4.15 - 5.6  [94%]

  Open Ports (4 found):
  PORT     PROTO  SERVICE        VERSION                   RISK
  --------------------------------------------------------------------------------
  22       tcp    ssh            OpenSSH 8.2p1             MEDIUM — SSH - ensure key-based auth
  80       tcp    http           Apache httpd 2.4.41       MEDIUM — HTTP - unencrypted web traffic
  443      tcp    https          -                         LOW — HTTPS - encrypted, verify cert
  8080     tcp    http-proxy     -                         MEDIUM — HTTP-alt - often dev/admin panels
```

---

## Risk Classification Logic

| Risk Level | Example Ports | Reason |
|---|---|---|
| 🔴 HIGH | 21, 23, 445, 3389, 3306 | Plaintext protocols, known exploit vectors |
| 🟡 MEDIUM | 22, 80, 25, 8080 | Commonly misconfigured or targeted |
| 🟢 LOW | 443, 53 | Encrypted / standard, still verify config |
| ℹ️ INFO | Others | Review manually |

---

## Tech Stack

- **Python 3.8+**
- **python-nmap** — Python wrapper for Nmap
- **Nmap** — underlying scan engine (must be installed separately)

---

## Author

**Nagaram Chakradhar Singh**  
B.Tech CSE @ Annamacharya Institute of Technology and Sciences, Tirupati  
GitHub: [NCHAKRADHAR-SINGH1](https://github.com/NCHAKRADHAR-SINGH1)  
LeetCode: [chakradharSingh](https://leetcode.com/u/chakradharSingh/)
