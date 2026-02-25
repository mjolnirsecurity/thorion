# ⚡ Thorion

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Linux-green?style=for-the-badge&logo=linux" alt="Platform">
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge" alt="License">
</p>

```
████████╗██╗  ██╗ ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
╚══██╔══╝██║  ██║██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
   ██║   ███████║██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
   ██║   ██╔══██║██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
   ██║   ██║  ██║╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
```

**Advanced Tor OSINT Investigation Framework**

A comprehensive Tor anonymization and darkweb OSINT tool designed for legitimate security investigations. Thorion combines the best features of existing Tor routing tools with advanced OSINT capabilities specifically designed for darkweb investigations.

---

## 🎯 Key Features

### Transparent Proxy
- **Full System Torification**: Route all system traffic through Tor
- **IPv6 Leak Prevention**: Automatically disable IPv6 to prevent leaks
- **DNS Leak Prevention**: Force all DNS queries through Tor
- **Kill Switch**: Drop all non-Tor traffic automatically
- **Country-Specific Exit Nodes**: Select exit nodes from specific countries

### OSINT Capabilities
- **Onion Site Scanner**: Check accessibility and extract metadata from .onion sites
- **Multi-Engine Search**: Search Ahmia, Torch, Haystak for darkweb content
- **Site Crawler**: Crawl .onion sites with configurable depth
- **Content Analysis**: Extract emails, cryptocurrency addresses, and other IOCs
- **Evidence Collection**: Hash and document findings for forensic use

### Investigation Management
- **Session Tracking**: Log all investigation activities
- **Evidence Hashing**: SHA256 hashing of all collected evidence
- **Report Generation**: Generate Markdown, JSON, or HTML reports
- **Circuit Management**: Request new Tor identities as needed

### Security Features
- **MAC Address Randomization**: Randomize network interface MAC addresses
- **Hostname Randomization**: Change system hostname for anonymity
- **Comprehensive Leak Testing**: Test for IP, DNS, and IPv6 leaks
- **Tor-over-Tor Prevention**: Prevent dangerous Tor-over-Tor scenarios

---

## 📋 Requirements

- **OS**: Linux (Kali, Debian, Ubuntu, Arch, Fedora supported)
- **Python**: 3.8+
- **Root Access**: Required for iptables configuration
- **Tor**: Installed and configured

### Python Dependencies
- `rich` - Terminal formatting
- `requests` - HTTP requests
- `stem` - Tor controller
- `beautifulsoup4` - HTML parsing
- `PySocks` - SOCKS proxy support

---

## 🚀 Installation

### Quick Install
```bash
git clone https://github.com/mjolnirsecurity/thorion.git
cd thorion
sudo bash install.sh
```

### Manual Install
```bash
# Install system dependencies
sudo apt update && sudo apt install -y tor iptables python3 python3-pip

# Install Python dependencies
pip3 install rich requests stem beautifulsoup4 PySocks --break-system-packages

# Copy to /opt
sudo mkdir -p /opt/thorion
sudo cp -r * /opt/thorion/
sudo chmod +x /opt/thorion/thorion.py

# Create symlink
sudo ln -s /opt/thorion/thorion.py /usr/local/bin/thorion
```

---

## 📖 Usage

### Interactive Mode (Recommended)
```bash
sudo thorion --interactive
# or simply
sudo thorion
```

### Command Line Options

```bash
# Start transparent proxy
sudo thorion --start

# Start with specific exit country
sudo thorion --start --country us

# Stop and restore network
sudo thorion --stop

# Check current status
sudo thorion --status

# Get new Tor identity
sudo thorion --new-identity

# Check .onion site status
sudo thorion --check-onion duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion

# Randomize MAC address
sudo thorion --mac-random

# Show help
sudo thorion --help
```

### Interactive Menu Options

```
═══ Thorion Menu ═══
[1] Start Transparent Proxy
[2] Stop Transparent Proxy
[3] Check Status
[4] Get New Identity (New Circuit)
[5] Change Exit Country
[6] Randomize MAC Address
[7] Start Investigation Session
[8] Check .onion Site Status
[9] Search Darkweb (Ahmia)
[10] Run Leak Tests
[11] Generate Session Report
[0] Exit
```

---

## 🔬 OSINT Investigation Workflow

### 1. Start an Investigation Session
```bash
sudo thorion --interactive
# Select option 7 to start session
# Enter a descriptive session name
```

### 2. Enable Anonymization
```bash
# Select option 1 to start transparent proxy
# Optionally select exit country
```

### 3. Conduct Investigation
- **Option 8**: Check specific .onion sites
- **Option 9**: Search darkweb via Ahmia
- **Option 4**: Get new identity between investigations

### 4. Generate Report
```bash
# Select option 11 to generate report
# Report saved to ~/.thorion/reports/
```

---

## 📁 Directory Structure

```
~/.thorion/
├── config.json           # Configuration file
├── sessions/             # Investigation sessions
│   └── session_YYYYMMDD_HHMMSS/
│       ├── metadata.json
│       ├── session.log
│       ├── evidence/
│       └── screenshots/
├── reports/              # Generated reports
├── logs/                 # Application logs
└── crawls/               # Crawler output
```

---

## 🛡️ Security Considerations

### What Thorion Protects Against
- ✅ IP address exposure
- ✅ DNS leaks
- ✅ IPv6 leaks
- ✅ WebRTC leaks (when used with Tor Browser)
- ✅ Traffic analysis (transparent proxy)

### What Thorion Does NOT Protect Against
- ❌ Browser fingerprinting (use Tor Browser)
- ❌ Timing attacks
- ❌ Malware on your system
- ❌ Physical security threats
- ❌ Compromised exit nodes
- ❌ User error/OPSEC failures

### Best Practices
1. **Use Tor Browser** for web browsing when Thorion is active
2. **Don't enable JavaScript** on untrusted sites
3. **Use different identities** for different investigations
4. **Don't log into personal accounts** while investigating
5. **Document everything** using investigation sessions
6. **Verify anonymity** using leak tests before each session

---

## 🌍 Supported Exit Countries

| Code | Country | Code | Country |
|------|---------|------|---------|
| `us` | United States | `de` | Germany |
| `nl` | Netherlands | `ch` | Switzerland |
| `se` | Sweden | `no` | Norway |
| `fi` | Finland | `ca` | Canada |
| `gb` | United Kingdom | `fr` | France |
| `at` | Austria | `ro` | Romania |
| `cz` | Czech Republic | `jp` | Japan |
| `au` | Australia | `sg` | Singapore |
| `br` | Brazil | `is` | Iceland |

---

## 🔧 Configuration

Configuration is stored in `~/.thorion/config.json`:

```json
{
  "tor_trans_port": 9040,
  "tor_dns_port": 5353,
  "tor_socks_port": 9050,
  "tor_control_port": 9051,
  "auto_mac_change": false,
  "auto_hostname_change": false,
  "exit_country": null,
  "session_logging": true
}
```

---

## 📊 Why Thorion?

Most existing Tor routing tools focus solely on transparent proxy functionality. Thorion goes further:

| Feature | Thorion | Typical Tor Routing Tools |
|---------|---------|--------------------------|
| Transparent Proxy | ✅ | ✅ |
| IPv6 Leak Prevention | ✅ | Varies |
| DNS Leak Prevention | ✅ | Varies |
| Country Selection | ✅ | Sometimes |
| MAC Randomization | ✅ | ❌ |
| OSINT Capabilities | ✅ | ❌ |
| .onion Site Scanning | ✅ | ❌ |
| Darkweb Search | ✅ | ❌ |
| Investigation Sessions | ✅ | ❌ |
| Evidence Collection | ✅ | ❌ |
| Report Generation | ✅ | ❌ |
| Interactive Mode | ✅ | ❌ |
| Rich Terminal UI | ✅ | ❌ |
| Web Browser Integration | ✅ | ❌ |

---

## 🚫 Legal Disclaimer

**Thorion is designed for legitimate OSINT investigations, security research, and privacy protection.**

- Only use Thorion for lawful purposes
- Always obtain proper authorization before investigating
- Comply with all applicable laws in your jurisdiction
- The developers are not responsible for misuse of this tool
- Using Tor does not make illegal activities legal

---

## 🤝 Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request

---

## 📜 License

MIT License - See [LICENSE](LICENSE) for details.

---

## 🗺️ Roadmap

- **Tyr Integration**: Upcoming integration with [Tyr by Mjolnir Labs](https://tyr.mjolnirlabs.com/) for centralized case management and collaborative investigations
- **Enhanced Browser Capture**: Selenium-based browser for full page screenshots and JavaScript rendering
- **Plugin Architecture**: Extensible plugin system for custom OSINT modules
- **API Mode**: RESTful API for integration with other security tools

---

## 🙏 Acknowledgments

- [Tor Project](https://www.torproject.org/) - For the Tor network
- [Ahmia](https://ahmia.fi/) - Darkweb search engine
- The open-source Tor routing community for inspiration

---

<p align="center">
  <strong>⚡ Thorion - A Mjolnir Security Tool ⚡</strong><br>
  <em>Empowering legitimate darkweb investigations</em>
</p>
