# 🔒 Network Security Scanner

A professional Python-based network security scanner that identifies devices, scans for open ports, and detects potential security vulnerabilities on your local network.

## 🎯 Features

- **Automated Device Discovery** - Quickly identifies all active devices on your network
- **Port Scanning** - Checks common ports for open services (HTTP, SSH, SMB, RDP, etc.)
- **Security Analysis** - Flags potentially risky open ports and provides recommendations
- **Device Identification** - Attempts to identify device types (computers, phones, IoT devices)
- **Multiple Report Formats**:
  - Color-coded terminal output
  - HTML reports with visual styling
  - JSON exports for integration with other tools
- **Change Detection** - Compares scans over time to identify new or removed devices
- **Multi-threaded Scanning** - Fast, efficient scanning using concurrent threads

## 🚀 Quick Start

### Prerequisites

- Python 3.7 or higher
- Network access (obviously!)

### Installation

1. Clone this repository:
```bash
git clone https://github.com/yourusername/network-security-scanner.git
cd network-security-scanner
```

2. Run the scanner:
```bash
python network_scanner.py
```

**Note:** On Windows, you may need to run as Administrator for full functionality.

## 📊 What It Scans

The scanner checks for these common ports:

| Port | Service | Risk Level |
|------|---------|------------|
| 21 | FTP | ⚠️ High (unencrypted) |
| 22 | SSH | ✅ Low (if updated) |
| 23 | Telnet | ⚠️ High (unencrypted) |
| 80 | HTTP | ✅ Low |
| 443 | HTTPS | ✅ Low |
| 445 | SMB | ⚠️ High (ransomware target) |
| 3389 | RDP | ⚠️ High (brute force target) |
| And more... | | |

## 📁 Output Files

All scan reports are saved in the `scan_reports/` directory:

- `scan_YYYYMMDD_HHMMSS.json` - Raw scan data in JSON format
- `report_YYYYMMDD_HHMMSS.html` - Beautiful HTML report (open in browser)

## 🛡️ Security Concerns Detected

The scanner will flag these security concerns:

- **Open FTP (Port 21)** - Unencrypted file transfer protocol
- **Open Telnet (Port 23)** - Unencrypted remote access
- **Open SMB (Port 445)** - Target for ransomware attacks (WannaCry, etc.)
- **Open RDP (Port 3389)** - Commonly targeted for brute force attacks
- **Open VNC (Port 5900)** - Often has weak authentication

## 🎨 Sample Output

```
╔══════════════════════════════════════════════════════════╗
║          NETWORK SECURITY SCANNER v2.0                   ║
║          Professional Network Analysis Tool              ║
╚══════════════════════════════════════════════════════════╝

Your IP: 192.168.1.100
Scanning network: 192.168.1.0/24

[PHASE 1] Discovering active devices...
  ✓ Found: 192.168.1.1
  ✓ Found: 192.168.1.105
  ✓ Found: 192.168.1.215

Found 3 active device(s)

[PHASE 2] Scanning ports on active devices...
```

## 🤔 Understanding Your Results

### IP Addresses
- **192.168.1.1** - Usually your router/gateway
- **192.168.1.2-254** - Other devices on your network

### Device Types
The scanner attempts to identify devices by analyzing:
- Hostname patterns (iPhone, Desktop, etc.)
- Open port combinations
- Service fingerprints

### What's Normal?
- **Port 80/443 open** - Web servers, routers, printers
- **Port 445 open** - Windows file sharing (normal for PCs)
- **Port 22 open** - SSH servers, NAS devices

### What's Concerning?
- **Port 23 (Telnet)** - Outdated, should be replaced with SSH
- **Port 21 (FTP)** - Should use SFTP instead
- **Multiple high-risk ports** - May indicate misconfiguration

## 🔧 Customization

Want to scan different ports? Edit the `common_ports` dictionary in the code:

```python
self.common_ports = {
    21: "FTP",
    22: "SSH",
    # Add your own ports here
    8888: "Custom Service"
}
```

## ⚖️ Legal & Ethical Use

**IMPORTANT:** Only scan networks you own or have explicit permission to scan. Unauthorized network scanning may be illegal in your jurisdiction.

This tool is intended for:
- ✅ Scanning your home network
- ✅ Educational purposes
- ✅ Security audits on networks you manage
- ✅ Understanding your network security posture

This tool is NOT for:
- ❌ Scanning networks without permission
- ❌ Unauthorized penetration testing
- ❌ Any malicious activities

## 🐛 Troubleshooting

**"Could not determine network range"**
- Check your internet connection
- Ensure you're connected to a network

**No devices found**
- Run as Administrator (Windows) or with sudo (Linux/Mac)
- Check firewall settings
- Some networks block ICMP (ping)

**Scan is slow**
- Normal for large networks (can take 3-5 minutes)
- Reduce `max_workers` in code for slower systems

## 🎓 Learning Resources

Built this project to learn about:
- Network protocols and ports
- Python socket programming
- Multi-threading and concurrency
- Security best practices
- Network reconnaissance techniques

## 📝 License

MIT License - feel free to use and modify!

## 🤝 Contributing

Found a bug? Want to add a feature? Pull requests welcome!

## ⭐ Acknowledgments

Built as a portfolio project to demonstrate:
- Python programming skills
- Network security knowledge
- Security tool development
- Professional code documentation

---

**Made with 🔒 by David Heffernan**
