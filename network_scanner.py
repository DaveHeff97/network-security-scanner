import socket
import ipaddress
import subprocess
import platform
import json
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

class Colors:
    """ANSI color codes for terminal output"""
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

class NetworkScanner:
    def __init__(self):
        # Common ports to scan and their typical services
        self.common_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            443: "HTTPS",
            445: "SMB",
            548: "AFP",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt"
        }

        # Ports that are commonly concerning if open
        self.risky_ports = {
            21: "FTP - Unencrypted file transfer",
            23: "Telnet - Unencrypted remote access",
            445: "SMB - Vulnerable to ransomware attacks",
            3389: "RDP - Common target for brute force attacks",
            5900: "VNC - Often has weak authentication"
        }

        self.scan_results = []
        self.scan_timestamp = datetime.now()
        self.reports_dir = Path("scan_reports")
        self.reports_dir.mkdir(exist_ok=True)

    def print_banner(self):
        """Print a cool ASCII banner"""
        banner = f"""
{Colors.CYAN}============================================================
          NETWORK SECURITY SCANNER v2.0
          Professional Network Analysis Tool
============================================================{Colors.ENDC}
"""
        print(banner)

    def get_local_network(self):
        """Get the local network IP range"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()

            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            return network, local_ip
        except Exception as e:
            print(f"{Colors.FAIL}Error getting network info: {e}{Colors.ENDC}")
            return None, None

    def ping_host(self, ip):
        """Check if a host is alive using ping"""
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', '-w', '1000', str(ip)]

        try:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
            return result.returncode == 0
        except:
            return False

    def scan_port(self, ip, port, timeout=0.5):
        """Scan a single port on a host"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((str(ip), port))
            sock.close()
            return result == 0
        except:
            return False

    def get_hostname(self, ip):
        """Try to get the hostname of an IP"""
        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
            return hostname
        except:
            return "Unknown"

    def identify_device_type(self, hostname, open_ports):
        """Try to identify what type of device this is"""
        hostname_lower = hostname.lower()

        # Check hostname for clues
        if any(x in hostname_lower for x in ['iphone', 'ipad', 'ios']):
            return "[MOBILE] iOS Device"
        elif 'android' in hostname_lower:
            return "[MOBILE] Android Device"
        elif any(x in hostname_lower for x in ['desktop', 'pc', 'laptop', 'workstation']):
            return "[COMPUTER] Desktop/Laptop"
        elif 'router' in hostname_lower or 'gateway' in hostname_lower:
            return "[NETWORK] Router/Gateway"
        elif any(x in hostname_lower for x in ['printer', 'print']):
            return "[PRINTER] Network Printer"
        elif any(x in hostname_lower for x in ['tv', 'roku', 'firetv', 'chromecast']):
            return "[MEDIA] Smart TV/Streaming"

        # Check ports for clues
        if 80 in open_ports or 443 in open_ports:
            if 22 in open_ports:
                return "[SERVER] Server/NAS"
            return "[WEB] Web Service"
        elif 445 in open_ports:
            return "[COMPUTER] Windows PC"
        elif 548 in open_ports:
            return "[COMPUTER] Mac Computer"

        return "[UNKNOWN] Unknown Device"

    def scan_host(self, ip):
        """Scan all common ports on a single host"""
        print(f"{Colors.BLUE}  → Scanning {ip}...{Colors.ENDC}")

        open_ports = []
        for port in self.common_ports.keys():
            if self.scan_port(ip, port):
                open_ports.append(port)

        if open_ports:
            hostname = self.get_hostname(ip)
            device_type = self.identify_device_type(hostname, open_ports)
            return {
                'ip': str(ip),
                'hostname': hostname,
                'device_type': device_type,
                'open_ports': open_ports,
                'scan_time': self.scan_timestamp.isoformat()
            }
        return None

    def scan_network(self):
        """Scan the entire local network"""
        self.print_banner()

        network, local_ip = self.get_local_network()
        if not network:
            print(f"{Colors.FAIL}Could not determine network range{Colors.ENDC}")
            return

        print(f"{Colors.GREEN}Your IP:{Colors.ENDC} {local_ip}")
        print(f"{Colors.GREEN}Scanning network:{Colors.ENDC} {network}")
        print(f"{Colors.WARNING}This may take a few minutes...{Colors.ENDC}\n")

        # Find active hosts
        print(f"{Colors.HEADER}[PHASE 1] Discovering active devices...{Colors.ENDC}")
        active_hosts = []

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(self.ping_host, ip): ip for ip in network.hosts()}

            for future in as_completed(futures):
                ip = futures[future]
                if future.result():
                    active_hosts.append(ip)
                    print(f"  {Colors.GREEN}[FOUND] {ip}{Colors.ENDC}")

        print(f"\n{Colors.BOLD}Found {len(active_hosts)} active device(s){Colors.ENDC}")

        # Scan ports on active hosts
        print(f"\n{Colors.HEADER}[PHASE 2] Scanning ports on active devices...{Colors.ENDC}")

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self.scan_host, ip): ip for ip in active_hosts}

            for future in as_completed(futures):
                result = future.result()
                if result:
                    self.scan_results.append(result)

        self.generate_terminal_report()
        self.save_json_report()
        self.generate_html_report()
        self.compare_with_previous_scan()

    def generate_terminal_report(self):
        """Generate a colorful terminal report"""
        print(f"\n{Colors.HEADER}{'='*60}")
        print("SCAN RESULTS")
        print(f"{'='*60}{Colors.ENDC}")

        if not self.scan_results:
            print(f"\n{Colors.GREEN}No open ports found on any devices. Network appears secure!{Colors.ENDC}")
            return

        security_issues = []

        for device in self.scan_results:
            print(f"\n{Colors.CYAN}{device['device_type']}{Colors.ENDC}")
            print(f"{Colors.BOLD}IP Address:{Colors.ENDC} {device['ip']}")
            print(f"{Colors.BOLD}Hostname:{Colors.ENDC} {device['hostname']}")
            print(f"{Colors.BOLD}Open Ports:{Colors.ENDC}")

            for port in device['open_ports']:
                service = self.common_ports.get(port, "Unknown")
                if port in self.risky_ports:
                    print(f"  {Colors.WARNING}[!] Port {port} ({service}){Colors.ENDC}")
                    issue = {
                        'ip': device['ip'],
                        'hostname': device['hostname'],
                        'port': port,
                        'risk': self.risky_ports[port]
                    }
                    security_issues.append(issue)
                else:
                    print(f"  {Colors.GREEN}[OK] Port {port} ({service}){Colors.ENDC}")

        # Security recommendations
        if security_issues:
            print(f"\n{Colors.FAIL}{'='*60}")
            print("[!] SECURITY CONCERNS DETECTED")
            print(f"{'='*60}{Colors.ENDC}")

            for issue in security_issues:
                print(f"\n{Colors.WARNING}[!] {issue['hostname']} ({issue['ip']}) - Port {issue['port']}{Colors.ENDC}")
                print(f"    Risk: {issue['risk']}")
                print(f"    Recommendation: Consider closing this port or using firewall rules")
        else:
            print(f"\n{Colors.GREEN}[OK] No major security concerns detected!{Colors.ENDC}")

        # Generate summary
        print(f"\n{Colors.HEADER}{'='*60}")
        print("SUMMARY")
        print(f"{'='*60}{Colors.ENDC}")
        print(f"Total devices with open ports: {len(self.scan_results)}")
        print(f"Security issues found: {len(security_issues)}")
        print(f"Scan completed: {self.scan_timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Reports saved to: {self.reports_dir}/")
        print(f"{'='*60}")

    def save_json_report(self):
        """Save scan results as JSON"""
        filename = self.reports_dir / f"scan_{self.scan_timestamp.strftime('%Y%m%d_%H%M%S')}.json"

        report_data = {
            'scan_time': self.scan_timestamp.isoformat(),
            'total_devices': len(self.scan_results),
            'devices': self.scan_results
        }

        with open(filename, 'w') as f:
            json.dump(report_data, f, indent=2)

        print(f"{Colors.GREEN}[OK] JSON report saved: {filename}{Colors.ENDC}")

    def generate_html_report(self):
        """Generate a nice HTML report"""
        filename = self.reports_dir / f"report_{self.scan_timestamp.strftime('%Y%m%d_%H%M%S')}.html"

        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Network Security Scan Report</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            margin: 0;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            padding: 30px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.3);
        }}
        h1 {{
            color: #667eea;
            border-bottom: 3px solid #667eea;
            padding-bottom: 10px;
        }}
        .device {{
            background: #f8f9fa;
            border-left: 4px solid #667eea;
            padding: 15px;
            margin: 15px 0;
            border-radius: 5px;
        }}
        .warning {{
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 15px;
            margin: 15px 0;
            border-radius: 5px;
        }}
        .port {{
            display: inline-block;
            background: #e7f3ff;
            padding: 5px 10px;
            margin: 5px;
            border-radius: 3px;
            font-family: monospace;
        }}
        .risky-port {{
            background: #ffebee;
            color: #c62828;
        }}
        .summary {{
            background: #e8f5e9;
            padding: 20px;
            border-radius: 5px;
            margin-top: 20px;
        }}
        .timestamp {{
            color: #666;
            font-size: 14px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>[SECURE] Network Security Scan Report</h1>
        <p class="timestamp">Scan Date: {self.scan_timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>

        <div class="summary">
            <h2>Summary</h2>
            <p><strong>Total Devices Scanned:</strong> {len(self.scan_results)}</p>
        </div>

        <h2>Device Details</h2>
"""

        for device in self.scan_results:
            html_content += f"""
        <div class="device">
            <h3>{device['device_type']} - {device['hostname']}</h3>
            <p><strong>IP Address:</strong> {device['ip']}</p>
            <p><strong>Open Ports:</strong></p>
            <div>
"""
            for port in device['open_ports']:
                service = self.common_ports.get(port, "Unknown")
                port_class = "risky-port" if port in self.risky_ports else "port"
                html_content += f'<span class="{port_class}">{port} ({service})</span>'

            html_content += "</div>"

            # Add warnings for risky ports
            risky = [p for p in device['open_ports'] if p in self.risky_ports]
            if risky:
                html_content += '<div class="warning"><strong>[!] Security Concern:</strong><ul>'
                for port in risky:
                    html_content += f'<li>Port {port}: {self.risky_ports[port]}</li>'
                html_content += '</ul></div>'

            html_content += "</div>"

        html_content += """
    </div>
</body>
</html>
"""

        with open(filename, 'w') as f:
            f.write(html_content)

        print(f"{Colors.GREEN}[OK] HTML report saved: {filename}{Colors.ENDC}")
        print(f"{Colors.CYAN}  Open it in your browser to view a nice visual report!{Colors.ENDC}")

    def compare_with_previous_scan(self):
        """Compare with previous scan to detect changes"""
        json_files = sorted(self.reports_dir.glob("scan_*.json"))

        if len(json_files) < 2:
            print(f"\n{Colors.CYAN}[i] No previous scan to compare with{Colors.ENDC}")
            return

        # Get the second-to-last scan (last is current)
        previous_file = json_files[-2]

        with open(previous_file, 'r') as f:
            previous_data = json.load(f)

        print(f"\n{Colors.HEADER}{'='*60}")
        print("CHANGES SINCE LAST SCAN")
        print(f"{'='*60}{Colors.ENDC}")

        previous_ips = {d['ip'] for d in previous_data['devices']}
        current_ips = {d['ip'] for d in self.scan_results}

        new_devices = current_ips - previous_ips
        removed_devices = previous_ips - current_ips

        if new_devices:
            print(f"\n{Colors.GREEN}New devices detected:{Colors.ENDC}")
            for ip in new_devices:
                device = next(d for d in self.scan_results if d['ip'] == ip)
                print(f"  + {ip} ({device['hostname']}) - {device['device_type']}")

        if removed_devices:
            print(f"\n{Colors.WARNING}Devices no longer visible:{Colors.ENDC}")
            for ip in removed_devices:
                device = next(d for d in previous_data['devices'] if d['ip'] == ip)
                print(f"  - {ip} ({device['hostname']})")

        if not new_devices and not removed_devices:
            print(f"{Colors.GREEN}No changes detected since last scan{Colors.ENDC}")


if __name__ == "__main__":
    try:
        scanner = NetworkScanner()
        scanner.scan_network()

        print(f"\n{Colors.CYAN}[Press Enter to exit]{Colors.ENDC}")
        input()
    except KeyboardInterrupt:
        print(f"\n\n{Colors.WARNING}Scan interrupted by user{Colors.ENDC}")
    except Exception as e:
        print(f"\n{Colors.FAIL}Error: {e}{Colors.ENDC}")