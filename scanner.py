#!/usr/bin/env python3
"""
Network Reconnaissance Tool
Author: Nagaram Chakradhar Singh
GitHub: https://github.com/NCHAKRADHAR-SINGH1
Description: Python-based network scanner using nmap to identify open ports,
             running services, OS fingerprints, and potential vulnerabilities.
"""

import nmap
import json
import argparse
import datetime
import sys
import ipaddress


def validate_target(target: str) -> bool:
    """Validate IP address or CIDR range."""
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        # Could be a hostname
        return len(target) > 0 and " " not in target


def run_basic_scan(nm: nmap.PortScanner, target: str) -> dict:
    """SYN scan on top 1000 ports with service version detection."""
    print(f"[*] Running basic scan on {target}...")
    nm.scan(hosts=target, arguments="-sV -T4 --open")
    return nm


def run_os_detection(nm: nmap.PortScanner, target: str) -> dict:
    """OS fingerprinting scan."""
    print(f"[*] Running OS detection on {target}...")
    nm.scan(hosts=target, arguments="-O -T4 --open")
    return nm


def run_vuln_scan(nm: nmap.PortScanner, target: str) -> dict:
    """NSE vulnerability script scan."""
    print(f"[*] Running vulnerability script scan on {target}...")
    nm.scan(hosts=target, arguments="--script vuln -T4")
    return nm


def run_stealth_scan(nm: nmap.PortScanner, target: str) -> dict:
    """SYN stealth scan (requires root)."""
    print(f"[*] Running stealth SYN scan on {target}...")
    nm.scan(hosts=target, arguments="-sS -T4 --open")
    return nm


def parse_results(nm: nmap.PortScanner) -> list:
    """Parse nmap results into structured format."""
    results = []

    for host in nm.all_hosts():
        host_info = {
            "ip": host,
            "hostname": nm[host].hostname() if nm[host].hostname() else "N/A",
            "state": nm[host].state(),
            "os_matches": [],
            "open_ports": [],
            "vulnerabilities": []
        }

        # OS detection
        if "osmatch" in nm[host]:
            for os in nm[host]["osmatch"][:3]:  # top 3 matches
                host_info["os_matches"].append({
                    "name": os.get("name", "Unknown"),
                    "accuracy": os.get("accuracy", "0") + "%"
                })

        # Port & service info
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in sorted(ports):
                port_data = nm[host][proto][port]
                if port_data["state"] == "open":
                    port_info = {
                        "port": port,
                        "protocol": proto,
                        "service": port_data.get("name", "unknown"),
                        "version": f"{port_data.get('product', '')} {port_data.get('version', '')}".strip(),
                        "extrainfo": port_data.get("extrainfo", ""),
                        "risk": assess_risk(port, port_data.get("name", ""))
                    }
                    host_info["open_ports"].append(port_info)

                    # Grab NSE script output (vuln scan)
                    if "script" in port_data:
                        for script_name, output in port_data["script"].items():
                            if any(kw in script_name for kw in ["vuln", "exploit", "cve"]):
                                host_info["vulnerabilities"].append({
                                    "port": port,
                                    "script": script_name,
                                    "output": output[:300]  # truncate long output
                                })

        results.append(host_info)
    return results


def assess_risk(port: int, service: str) -> str:
    """
    Simple rule-based risk classification for open ports.
    Mimics basic threat triage logic used in security assessments.
    """
    high_risk_ports = {
        21: "FTP - credentials often sent in plaintext",
        23: "Telnet - unencrypted remote access",
        445: "SMB - common ransomware/worm vector (e.g. EternalBlue)",
        3389: "RDP - brute-force and exploit target",
        1433: "MSSQL - database exposed",
        3306: "MySQL - database exposed",
        5900: "VNC - remote desktop, often weak auth",
    }
    medium_risk_ports = {
        22: "SSH - ensure key-based auth, disable root login",
        80: "HTTP - unencrypted web traffic",
        8080: "HTTP-alt - often dev/admin panels",
        25: "SMTP - mail server",
        110: "POP3 - mail, plaintext risk",
        143: "IMAP - mail, plaintext risk",
    }
    low_risk_ports = {
        443: "HTTPS - encrypted, verify cert validity",
        53: "DNS - check for open resolver",
    }

    if port in high_risk_ports:
        return f"HIGH — {high_risk_ports[port]}"
    elif port in medium_risk_ports:
        return f"MEDIUM — {medium_risk_ports[port]}"
    elif port in low_risk_ports:
        return f"LOW — {low_risk_ports[port]}"
    else:
        return "INFO — review manually"


def print_report(results: list, scan_type: str, target: str):
    """Print a formatted terminal report."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("\n" + "=" * 65)
    print(f"  NETWORK RECON REPORT")
    print(f"  Target  : {target}")
    print(f"  Scan    : {scan_type.upper()}")
    print(f"  Time    : {timestamp}")
    print("=" * 65)

    if not results:
        print("[!] No hosts found / all hosts down.")
        return

    for host in results:
        print(f"\n[HOST] {host['ip']}  ({host['hostname']})  — {host['state'].upper()}")

        if host["os_matches"]:
            print("\n  OS Detection:")
            for os in host["os_matches"]:
                print(f"    • {os['name']}  [{os['accuracy']}]")

        if host["open_ports"]:
            print(f"\n  Open Ports ({len(host['open_ports'])} found):")
            print(f"  {'PORT':<8} {'PROTO':<6} {'SERVICE':<14} {'VERSION':<25} RISK")
            print("  " + "-" * 80)
            for p in host["open_ports"]:
                version = p["version"][:23] if p["version"] else "-"
                print(f"  {p['port']:<8} {p['protocol']:<6} {p['service']:<14} {version:<25} {p['risk']}")
        else:
            print("\n  [!] No open ports detected.")

        if host["vulnerabilities"]:
            print(f"\n  ⚠  Potential Vulnerabilities ({len(host['vulnerabilities'])} found):")
            for v in host["vulnerabilities"]:
                print(f"\n    Port {v['port']} — {v['script']}")
                print(f"    {v['output'][:200]}")
        
        print()


def save_json(results: list, target: str, scan_type: str):
    """Save results to JSON file."""
    filename = f"scan_{target.replace('/', '_').replace('.', '_')}_{scan_type}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w") as f:
        json.dump({
            "scan_type": scan_type,
            "target": target,
            "timestamp": datetime.datetime.now().isoformat(),
            "results": results
        }, f, indent=2)
    print(f"[+] Results saved to {filename}")
    return filename


def main():
    parser = argparse.ArgumentParser(
        description="Network Reconnaissance Tool — Python + Nmap",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 scanner.py -t 192.168.1.1 -s basic
  python3 scanner.py -t 192.168.1.0/24 -s basic --json
  python3 scanner.py -t 192.168.1.1 -s os
  python3 scanner.py -t 192.168.1.1 -s vuln
  python3 scanner.py -t 192.168.1.1 -s stealth   (requires sudo)

⚠  Only scan networks/hosts you own or have explicit permission to test.
        """
    )
    parser.add_argument("-t", "--target", required=True,
                        help="Target IP, hostname, or CIDR range (e.g. 192.168.1.0/24)")
    parser.add_argument("-s", "--scan", choices=["basic", "os", "vuln", "stealth"],
                        default="basic", help="Scan type (default: basic)")
    parser.add_argument("--json", action="store_true",
                        help="Save results to JSON file")

    args = parser.parse_args()

    if not validate_target(args.target):
        print(f"[!] Invalid target: {args.target}")
        sys.exit(1)

    print(f"\n  Network Recon Tool — github.com/NCHAKRADHAR-SINGH1")
    print(f"  ⚠  Only use on networks you own or have permission to scan.\n")

    nm = nmap.PortScanner()

    scan_funcs = {
        "basic":   run_basic_scan,
        "os":      run_os_detection,
        "vuln":    run_vuln_scan,
        "stealth": run_stealth_scan
    }

    try:
        scan_funcs[args.scan](nm, args.target)
        results = parse_results(nm)
        print_report(results, args.scan, args.target)

        if args.json:
            save_json(results, args.target, args.scan)

    except nmap.PortScannerError as e:
        print(f"[!] Nmap error: {e}")
        print("[!] Make sure nmap is installed: sudo apt install nmap")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(0)


if __name__ == "__main__":
    main()
