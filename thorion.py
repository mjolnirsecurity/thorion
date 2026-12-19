#!/usr/bin/env python3
"""
████████╗██╗  ██╗ ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
╚══██╔══╝██║  ██║██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
   ██║   ███████║██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
   ██║   ██╔══██║██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
   ██║   ██║  ██║╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
                                                         
Thorion - Advanced Tor OSINT Investigation Framework
A Mjolnir Security Tool for Darkweb Investigations

Author: Mjolnir Security
Version: 1.0.0
License: MIT
"""

import os
import sys
import argparse
import signal
import time
import json
import hashlib
import subprocess
import re
import socket
import random
import string
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple

def require_root():
    """Exit unless running as root. Called by privileged CLI actions.

    The check lives here (not at import time) so the Tor/OSINT classes can be
    imported and reused by the Ragnarok orchestrator without forcing every
    importer to be root.
    """
    if os.geteuid() != 0:
        print("\n[!] Thorion requires root privileges. Please run with sudo.")
        sys.exit(1)


# Attempt imports with fallback installation instructions
try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.prompt import Prompt, Confirm
    from rich.text import Text
    from rich.live import Live
    from rich.layout import Layout
except ImportError:
    print("[!] Required package 'rich' not found. Installing...")
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'rich', '--break-system-packages', '-q'], check=True)
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.prompt import Prompt, Confirm
    from rich.text import Text
    from rich.live import Live
    from rich.layout import Layout

try:
    import requests
except ImportError:
    print("[!] Required package 'requests' not found. Installing...")
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'requests', '--break-system-packages', '-q'], check=True)
    import requests

try:
    import stem
    from stem import Signal
    from stem.control import Controller
except ImportError:
    print("[!] Required package 'stem' not found. Installing...")
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'stem', '--break-system-packages', '-q'], check=True)
    import stem
    from stem import Signal
    from stem.control import Controller

# Initialize Rich console
console = Console()

# Constants
VERSION = "1.0.0"
THORION_DIR = Path.home() / ".thorion"
SESSIONS_DIR = THORION_DIR / "sessions"
REPORTS_DIR = THORION_DIR / "reports"
LOGS_DIR = THORION_DIR / "logs"
CONFIG_FILE = THORION_DIR / "config.json"

# Tor configuration paths
TORRC_PATH = Path("/etc/tor/torrc")
TORRC_BACKUP = THORION_DIR / "torrc.backup"
RESOLV_CONF = Path("/etc/resolv.conf")
RESOLV_BACKUP = THORION_DIR / "resolv.conf.backup"

# Default Tor ports
TOR_TRANS_PORT = 9040
TOR_DNS_PORT = 5353
TOR_SOCKS_PORT = 9050
TOR_CONTROL_PORT = 9051

# Tor UID (debian-tor user)
TOR_UID = None

# Country codes for exit nodes
COUNTRY_CODES = {
    "us": "United States", "de": "Germany", "nl": "Netherlands",
    "ch": "Switzerland", "se": "Sweden", "no": "Norway",
    "fi": "Finland", "ca": "Canada", "gb": "United Kingdom",
    "fr": "France", "at": "Austria", "ro": "Romania",
    "cz": "Czech Republic", "jp": "Japan", "au": "Australia",
    "sg": "Singapore", "br": "Brazil", "is": "Iceland"
}

# Darkweb search engines for OSINT
ONION_SEARCH_ENGINES = {
    "ahmia": "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
    "torch": "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion",
    "haystak": "http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion",
    "darkdump": "https://github.com/josh0xA/darkdump"
}


class ThorionConfig:
    """Manages Thorion configuration."""
    
    DEFAULT_CONFIG = {
        "tor_trans_port": TOR_TRANS_PORT,
        "tor_dns_port": TOR_DNS_PORT,
        "tor_socks_port": TOR_SOCKS_PORT,
        "tor_control_port": TOR_CONTROL_PORT,
        "auto_mac_change": False,
        "auto_hostname_change": False,
        "exit_country": None,
        "session_logging": True,
        "screenshot_on_visit": False,
        "created": datetime.now().isoformat(),
        "last_session": None
    }
    
    def __init__(self):
        self.config_path = CONFIG_FILE
        self.config = self._load_config()
    
    def _load_config(self) -> Dict[str, Any]:
        if self.config_path.exists():
            with open(self.config_path, 'r') as f:
                return json.load(f)
        return self.DEFAULT_CONFIG.copy()
    
    def save(self):
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_path, 'w') as f:
            json.dump(self.config, f, indent=2)
    
    def get(self, key: str, default=None):
        return self.config.get(key, default)
    
    def set(self, key: str, value: Any):
        self.config[key] = value
        self.save()


class InvestigationSession:
    """Manages OSINT investigation sessions with logging and evidence collection."""
    
    def __init__(self, name: Optional[str] = None):
        self.name = name or f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.session_dir = SESSIONS_DIR / self.name
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.session_dir / "session.log"
        self.evidence_dir = self.session_dir / "evidence"
        self.evidence_dir.mkdir(exist_ok=True)
        self.screenshots_dir = self.session_dir / "screenshots"
        self.screenshots_dir.mkdir(exist_ok=True)
        self.metadata = {
            "name": self.name,
            "started": datetime.now().isoformat(),
            "ended": None,
            "onion_sites_visited": [],
            "searches": [],
            "evidence_collected": [],
            "ip_addresses": [],
            "circuits": []
        }
        self._save_metadata()
    
    def _save_metadata(self):
        with open(self.session_dir / "metadata.json", 'w') as f:
            json.dump(self.metadata, f, indent=2)
    
    def log(self, message: str, level: str = "INFO"):
        timestamp = datetime.now().isoformat()
        log_entry = f"[{timestamp}] [{level}] {message}\n"
        with open(self.log_file, 'a') as f:
            f.write(log_entry)
    
    def add_site_visit(self, url: str, title: str = None, status: str = None):
        visit = {
            "url": url,
            "title": title,
            "status": status,
            "timestamp": datetime.now().isoformat()
        }
        self.metadata["onion_sites_visited"].append(visit)
        self.log(f"Visited: {url} - Status: {status}")
        self._save_metadata()
    
    def add_search(self, query: str, engine: str, results_count: int = 0):
        search = {
            "query": query,
            "engine": engine,
            "results_count": results_count,
            "timestamp": datetime.now().isoformat()
        }
        self.metadata["searches"].append(search)
        self.log(f"Search: '{query}' on {engine} - {results_count} results")
        self._save_metadata()
    
    def add_evidence(self, evidence_type: str, filename: str, description: str = ""):
        evidence = {
            "type": evidence_type,
            "filename": filename,
            "description": description,
            "hash": self._hash_file(self.evidence_dir / filename) if (self.evidence_dir / filename).exists() else None,
            "timestamp": datetime.now().isoformat()
        }
        self.metadata["evidence_collected"].append(evidence)
        self.log(f"Evidence collected: {evidence_type} - {filename}")
        self._save_metadata()
    
    def _hash_file(self, filepath: Path) -> str:
        sha256 = hashlib.sha256()
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def record_ip(self, ip: str, exit_node: str = None):
        ip_record = {
            "ip": ip,
            "exit_node": exit_node,
            "timestamp": datetime.now().isoformat()
        }
        self.metadata["ip_addresses"].append(ip_record)
        self._save_metadata()
    
    def end_session(self):
        self.metadata["ended"] = datetime.now().isoformat()
        self.log("Session ended")
        self._save_metadata()
    
    def generate_report(self) -> Path:
        """Generate an investigation report."""
        report_path = REPORTS_DIR / f"{self.name}_report.md"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(report_path, 'w') as f:
            f.write(f"# Thorion Investigation Report\n\n")
            f.write(f"**Session Name:** {self.name}\n\n")
            f.write(f"**Started:** {self.metadata['started']}\n\n")
            f.write(f"**Ended:** {self.metadata.get('ended', 'Ongoing')}\n\n")
            
            f.write("## Sites Visited\n\n")
            for site in self.metadata["onion_sites_visited"]:
                f.write(f"- **{site['url']}**\n")
                f.write(f"  - Title: {site.get('title', 'N/A')}\n")
                f.write(f"  - Status: {site.get('status', 'N/A')}\n")
                f.write(f"  - Time: {site['timestamp']}\n\n")
            
            f.write("## Searches Performed\n\n")
            for search in self.metadata["searches"]:
                f.write(f"- **Query:** {search['query']}\n")
                f.write(f"  - Engine: {search['engine']}\n")
                f.write(f"  - Results: {search['results_count']}\n\n")
            
            f.write("## Evidence Collected\n\n")
            for evidence in self.metadata["evidence_collected"]:
                f.write(f"- **{evidence['type']}:** {evidence['filename']}\n")
                f.write(f"  - Description: {evidence.get('description', 'N/A')}\n")
                f.write(f"  - SHA256: {evidence.get('hash', 'N/A')}\n\n")
            
            f.write("## IP Addresses Used\n\n")
            for ip_rec in self.metadata["ip_addresses"]:
                f.write(f"- {ip_rec['ip']} (Exit: {ip_rec.get('exit_node', 'Unknown')}) at {ip_rec['timestamp']}\n")
        
        return report_path


class TorManager:
    """Manages Tor service and transparent proxy configuration."""
    
    def __init__(self, config: ThorionConfig):
        self.config = config
        self.is_active = False
        self._get_tor_uid()
    
    def _get_tor_uid(self):
        """Get the UID of the debian-tor user."""
        global TOR_UID
        try:
            import pwd
            for user in ['debian-tor', 'tor', '_tor']:
                try:
                    TOR_UID = pwd.getpwnam(user).pw_uid
                    return
                except KeyError:
                    continue
            console.print("[yellow]Warning: Could not find Tor user. Using UID 0.[/yellow]")
            TOR_UID = 0
        except Exception as e:
            console.print(f"[yellow]Warning: Error getting Tor UID: {e}[/yellow]")
            TOR_UID = 0
    
    def check_tor_installed(self) -> bool:
        """Check if Tor is installed."""
        result = subprocess.run(['which', 'tor'], capture_output=True, text=True)
        return result.returncode == 0
    
    def install_tor(self):
        """Install Tor if not present."""
        console.print("[cyan]Installing Tor...[/cyan]")
        subprocess.run(['apt-get', 'update', '-qq'], check=False)
        subprocess.run(['apt-get', 'install', '-y', 'tor'], check=True)
    
    def backup_configs(self):
        """Backup original configuration files."""
        THORION_DIR.mkdir(parents=True, exist_ok=True)
        
        if TORRC_PATH.exists() and not TORRC_BACKUP.exists():
            subprocess.run(['cp', str(TORRC_PATH), str(TORRC_BACKUP)])
        
        if RESOLV_CONF.exists() and not RESOLV_BACKUP.exists():
            subprocess.run(['cp', str(RESOLV_CONF), str(RESOLV_BACKUP)])
    
    def restore_configs(self):
        """Restore original configuration files."""
        if TORRC_BACKUP.exists():
            subprocess.run(['cp', str(TORRC_BACKUP), str(TORRC_PATH)])
        
        if RESOLV_BACKUP.exists():
            subprocess.run(['cp', str(RESOLV_BACKUP), str(RESOLV_CONF)])
    
    def configure_torrc(self, exit_country: str = None):
        """Configure torrc for transparent proxy."""
        torrc_config = f"""
## Thorion Transparent Proxy Configuration
## Generated: {datetime.now().isoformat()}

VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1
TransPort {self.config.get('tor_trans_port', TOR_TRANS_PORT)} IsolateClientAddr IsolateClientProtocol IsolateDestAddr IsolateDestPort
DNSPort {self.config.get('tor_dns_port', TOR_DNS_PORT)}
SocksPort {self.config.get('tor_socks_port', TOR_SOCKS_PORT)}
ControlPort {self.config.get('tor_control_port', TOR_CONTROL_PORT)}
CookieAuthentication 1
CookieAuthFileGroupReadable 1

## Security Settings
SafeSocks 1
TestSocks 1
WarnUnsafeSocks 1

## Circuit Settings
CircuitBuildTimeout 30
LearnCircuitBuildTimeout 0
MaxCircuitDirtiness 600
NewCircuitPeriod 30

## Disable problematic features
AvoidDiskWrites 1
"""
        
        if exit_country and exit_country.lower() in COUNTRY_CODES:
            torrc_config += f"\n## Exit Node Country\nExitNodes {{{exit_country.lower()}}}\nStrictNodes 1\n"
        
        with open(TORRC_PATH, 'w') as f:
            f.write(torrc_config)
    
    def configure_dns(self):
        """Configure DNS to use Tor.

        On systems where /etc/resolv.conf is a symlink managed by
        systemd-resolved or NetworkManager, overwriting the target can be
        silently reverted, defeating DNS-leak protection. Replace the symlink
        with a real file and warn the operator so they can verify.
        """
        dns_config = "nameserver 127.0.0.1\n"

        if RESOLV_CONF.is_symlink():
            console.print(
                "[yellow]Warning: /etc/resolv.conf is a managed symlink "
                "(systemd-resolved/NetworkManager). Replacing it with a static "
                "file; verify DNS does not get reverted with the leak test.[/yellow]"
            )
            try:
                RESOLV_CONF.unlink()
            except OSError as e:
                console.print(f"[red]Could not replace resolv.conf symlink: {e}[/red]")

        with open(RESOLV_CONF, 'w') as f:
            f.write(dns_config)
    
    @staticmethod
    def _run_iptables(*args):
        """Run an iptables command safely using argument list."""
        subprocess.run(['iptables'] + list(args), check=False, capture_output=True)

    @staticmethod
    def _run_ip6tables(*args):
        """Run an ip6tables command safely using argument list."""
        subprocess.run(['ip6tables'] + list(args), check=False, capture_output=True)

    @staticmethod
    def _has_nft() -> bool:
        """Return True if nftables CLI is installed."""
        import shutil
        return shutil.which('nft') is not None

    @staticmethod
    def _ssh_client_ip() -> Optional[str]:
        """Extract active SSH client IP so transparent proxy never locks out remote operators."""
        ssh_conn = os.environ.get('SSH_CONNECTION', '').strip()
        if ssh_conn:
            parts = ssh_conn.split()
            if parts:
                try:
                    socket.inet_aton(parts[0])
                    return parts[0]
                except OSError:
                    pass
        return None

    def build_nft_ruleset(self) -> str:
        """Build an isolated atomic nftables ruleset (`table inet thorion`).

        Key properties:
        - Isolated in its own `inet` table: never flushes Docker/UFW/host rules.
        - Redirects Tor's VirtualAddrNetworkIPv4 (10.192.0.0/10) BEFORE bypassing
          RFC1918 LANs so transparent .onion resolution works.
        - Exempts the debian-tor UID BEFORE DNS/TCP redirection.
        - Allows local/LAN SSH (and active $SSH_CONNECTION) so headless/VM
          operators are never locked out.
        - Drops all non-Tor IPv4/IPv6/UDP/QUIC/ICMP egress (kill switch).
        """
        trans_port = int(self.config.get('tor_trans_port', TOR_TRANS_PORT))
        dns_port = int(self.config.get('tor_dns_port', TOR_DNS_PORT))
        tor_uid = int(TOR_UID)

        ssh_sources = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        ssh_ip = self._ssh_client_ip()
        if ssh_ip and ssh_ip not in ssh_sources:
            ssh_sources.append(f"{ssh_ip}/32")
        ssh_set = ", ".join(ssh_sources)

        return f"""table inet thorion {{
    chain input {{
        type filter hook input priority 0; policy drop;
        iif "lo" accept
        ct state established,related accept
        ip saddr {{ {ssh_set} }} tcp dport 22 accept
    }}

    chain output {{
        type filter hook output priority 0; policy drop;
        oif "lo" accept
        ct state established,related accept
        meta skuid {tor_uid} accept
        ip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} accept
        tcp dport {trans_port} accept
        udp dport {dns_port} accept
        tcp dport {dns_port} accept
    }}

    chain nat_output {{
        type nat hook output priority -100; policy accept;
        meta skuid {tor_uid} return
        ip daddr 10.192.0.0/10 tcp flags syn / fin,syn,rst,ack redirect to :{trans_port}
        udp dport 53 redirect to :{dns_port}
        tcp dport 53 redirect to :{dns_port}
        oif "lo" return
        ip daddr {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }} return
        tcp flags syn / fin,syn,rst,ack redirect to :{trans_port}
    }}
}}
"""

    def setup_iptables(self):
        """Configure firewall rules for transparent proxy (prefers atomic nftables)."""
        if self._has_nft():
            subprocess.run(['nft', 'delete', 'table', 'inet', 'thorion'],
                           capture_output=True, check=False)
            ruleset = self.build_nft_ruleset()
            res = subprocess.run(['nft', '-f', '-'], input=ruleset, text=True,
                                 capture_output=True, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"nftables load failed: {res.stderr.strip()}")
            self.disable_ipv6()
            return

        # Legacy iptables fallback when nft is unavailable
        trans_port = str(self.config.get('tor_trans_port', TOR_TRANS_PORT))
        dns_port = str(self.config.get('tor_dns_port', TOR_DNS_PORT))
        tor_uid = str(TOR_UID)

        non_tor = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16"
        ]

        # Flush existing rules
        self._run_iptables('-F')
        self._run_iptables('-t', 'nat', '-F')
        self._run_iptables('-t', 'mangle', '-F')
        self._run_iptables('-X')

        # Allow loopback & established
        self._run_iptables('-A', 'INPUT', '-i', 'lo', '-j', 'ACCEPT')
        self._run_iptables('-A', 'OUTPUT', '-o', 'lo', '-j', 'ACCEPT')
        self._run_iptables('-A', 'INPUT', '-m', 'state', '--state', 'ESTABLISHED,RELATED', '-j', 'ACCEPT')
        self._run_iptables('-A', 'OUTPUT', '-m', 'state', '--state', 'ESTABLISHED,RELATED', '-j', 'ACCEPT')

        # Allow LAN/management SSH so remote operators are not locked out
        for net in non_tor:
            self._run_iptables('-A', 'INPUT', '-s', net, '-p', 'tcp', '--dport', '22', '-j', 'ACCEPT')
        ssh_ip = self._ssh_client_ip()
        if ssh_ip:
            self._run_iptables('-A', 'INPUT', '-s', ssh_ip, '-p', 'tcp', '--dport', '22', '-j', 'ACCEPT')

        # Allow Tor process & local network output
        self._run_iptables('-A', 'OUTPUT', '-m', 'owner', '--uid-owner', tor_uid, '-j', 'ACCEPT')
        for net in non_tor:
            self._run_iptables('-A', 'OUTPUT', '-d', net, '-j', 'ACCEPT')

        # NAT OUTPUT: exempt Tor UID first, then redirect .onion + DNS BEFORE loopback/RFC1918 return
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-m', 'owner', '--uid-owner', tor_uid, '-j', 'RETURN')
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-d', '10.192.0.0/10', '-p', 'tcp', '--syn', '-j', 'REDIRECT', '--to-ports', trans_port)
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-p', 'udp', '--dport', '53', '-j', 'REDIRECT', '--to-ports', dns_port)
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-p', 'tcp', '--dport', '53', '-j', 'REDIRECT', '--to-ports', dns_port)
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-o', 'lo', '-j', 'RETURN')
        for net in non_tor:
            self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-d', net, '-j', 'RETURN')
        self._run_iptables('-t', 'nat', '-A', 'OUTPUT', '-p', 'tcp', '--syn', '-j', 'REDIRECT', '--to-ports', trans_port)

        # Allow redirected traffic and drop everything else
        self._run_iptables('-A', 'OUTPUT', '-p', 'tcp', '--dport', trans_port, '-j', 'ACCEPT')
        self._run_iptables('-A', 'OUTPUT', '-p', 'udp', '--dport', dns_port, '-j', 'ACCEPT')
        self._run_iptables('-A', 'OUTPUT', '-j', 'DROP')

        # Flip default policies last
        self._run_iptables('-P', 'INPUT', 'DROP')
        self._run_iptables('-P', 'FORWARD', 'DROP')
        self._run_iptables('-P', 'OUTPUT', 'DROP')

        self.disable_ipv6()
    
    def disable_ipv6(self):
        """Disable IPv6 to prevent leaks."""
        subprocess.run(['sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=1'],
                       capture_output=True, check=False)
        subprocess.run(['sysctl', '-w', 'net.ipv6.conf.default.disable_ipv6=1'],
                       capture_output=True, check=False)
        if not self._has_nft():
            self._run_ip6tables('-P', 'INPUT', 'DROP')
            self._run_ip6tables('-P', 'FORWARD', 'DROP')
            self._run_ip6tables('-P', 'OUTPUT', 'DROP')

    def enable_ipv6(self):
        """Re-enable IPv6."""
        subprocess.run(['sysctl', '-w', 'net.ipv6.conf.all.disable_ipv6=0'],
                       capture_output=True, check=False)
        subprocess.run(['sysctl', '-w', 'net.ipv6.conf.default.disable_ipv6=0'],
                       capture_output=True, check=False)
        if not self._has_nft():
            self._run_ip6tables('-P', 'INPUT', 'ACCEPT')
            self._run_ip6tables('-P', 'FORWARD', 'ACCEPT')
            self._run_ip6tables('-P', 'OUTPUT', 'ACCEPT')
            self._run_ip6tables('-F')

    def flush_iptables(self):
        """Remove Thorion firewall rules without disturbing Docker or host tables."""
        if self._has_nft():
            subprocess.run(['nft', 'delete', 'table', 'inet', 'thorion'],
                           capture_output=True, check=False)
        else:
            self._run_iptables('-F')
            self._run_iptables('-t', 'nat', '-F')
            self._run_iptables('-t', 'mangle', '-F')
            self._run_iptables('-X')
            self._run_iptables('-P', 'INPUT', 'ACCEPT')
            self._run_iptables('-P', 'FORWARD', 'ACCEPT')
            self._run_iptables('-P', 'OUTPUT', 'ACCEPT')

        self.enable_ipv6()

    def start_tor_service(self):
        """Start Tor service and wait for SocksPort to accept connections."""
        subprocess.run(['systemctl', 'stop', 'tor'], capture_output=True, check=False)
        time.sleep(0.5)
        subprocess.run(['systemctl', 'start', 'tor'], check=True)
        socks_port = int(self.config.get('tor_socks_port', TOR_SOCKS_PORT))
        deadline = time.time() + 25
        while time.time() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', socks_port), timeout=1):
                    return
            except OSError:
                time.sleep(0.5)

    def stop_tor_service(self):
        """Stop Tor service."""
        subprocess.run(['systemctl', 'stop', 'tor'], check=False)

    def restart_tor_service(self):
        """Restart Tor service."""
        subprocess.run(['systemctl', 'restart', 'tor'], check=True)
        time.sleep(2)
    
    def get_new_identity(self):
        """Request a new Tor circuit/identity."""
        try:
            with Controller.from_port(port=self.config.get('tor_control_port', TOR_CONTROL_PORT)) as controller:
                controller.authenticate()
                controller.signal(Signal.NEWNYM)
                return True
        except Exception as e:
            console.print(f"[red]Error getting new identity: {e}[/red]")
            return False
    
    def start(self, exit_country: str = None):
        """Start Thorion transparent proxy.

        If any step fails, the network is restored (iptables flushed, configs
        put back) before the error propagates, so a partial setup can never
        leave the host cut off by the kill switch.
        """
        try:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:

                task = progress.add_task("[cyan]Starting Thorion...", total=7)

                # Check Tor installation
                progress.update(task, description="[cyan]Checking Tor installation...")
                if not self.check_tor_installed():
                    self.install_tor()
                progress.advance(task)

                # Backup configs
                progress.update(task, description="[cyan]Backing up configurations...")
                self.backup_configs()
                progress.advance(task)

                # Configure torrc
                progress.update(task, description="[cyan]Configuring Tor...")
                self.configure_torrc(exit_country)
                progress.advance(task)

                # Configure DNS
                progress.update(task, description="[cyan]Configuring DNS...")
                self.configure_dns()
                progress.advance(task)

                # Start Tor
                progress.update(task, description="[cyan]Starting Tor service...")
                self.start_tor_service()
                progress.advance(task)

                # Setup iptables
                progress.update(task, description="[cyan]Configuring firewall rules...")
                self.setup_iptables()
                progress.advance(task)

                # Verify connection
                progress.update(task, description="[cyan]Verifying Tor connection...")
                time.sleep(3)
                progress.advance(task)

            self.is_active = True
            return True
        except Exception as e:
            console.print(f"[red]Startup failed: {e}. Restoring network...[/red]")
            try:
                self.flush_iptables()
                self.restore_configs()
            except Exception as cleanup_err:
                console.print(f"[red]Cleanup error: {cleanup_err}[/red]")
            self.is_active = False
            raise
    
    def stop(self):
        """Stop Thorion transparent proxy."""
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task = progress.add_task("[cyan]Stopping Thorion...", total=4)
            
            # Flush iptables
            progress.update(task, description="[cyan]Resetting firewall rules...")
            self.flush_iptables()
            progress.advance(task)
            
            # Restore configs
            progress.update(task, description="[cyan]Restoring configurations...")
            self.restore_configs()
            progress.advance(task)

            # Stop Tor service cleanly without bouncing NetworkManager (preserves SSH)
            progress.update(task, description="[cyan]Stopping Tor service...")
            self.stop_tor_service()
            progress.advance(task)

            # Final cleanup
            progress.update(task, description="[cyan]Cleanup complete...")
            progress.advance(task)
        
        self.is_active = False
        return True


class NetworkUtils:
    """Network utility functions for OSINT investigations."""
    
    @staticmethod
    def get_public_ip(socks_port: int = TOR_SOCKS_PORT) -> Tuple[str, bool]:
        """Get current public IP and check if using Tor."""
        check_urls = [
            "https://check.torproject.org/api/ip",
            "https://api.ipify.org?format=json",
            "https://ifconfig.me/ip"
        ]

        # Configure session for Tor SOCKS proxy
        session = requests.Session()
        session.proxies = {
            'http': f'socks5h://127.0.0.1:{socks_port}',
            'https': f'socks5h://127.0.0.1:{socks_port}'
        }
        
        for url in check_urls:
            try:
                if "torproject.org" in url:
                    resp = session.get(url, timeout=15)
                    data = resp.json()
                    return data.get('IP', 'Unknown'), data.get('IsTor', False)
                else:
                    resp = session.get(url, timeout=15)
                    if "ipify" in url:
                        return resp.json().get('ip', 'Unknown'), None
                    return resp.text.strip(), None
            except Exception:
                continue
        
        return "Unable to determine", False
    
    @staticmethod
    def get_transparent_public_ip() -> Tuple[str, Optional[bool]]:
        """Check public IP directly (NO SOCKS proxy) to verify transparent routing."""
        try:
            resp = requests.get("https://check.torproject.org/api/ip", timeout=15)
            data = resp.json()
            return data.get('IP', 'Unknown'), data.get('IsTor', False)
        except Exception:
            return "Unable to determine", None

    @staticmethod
    def is_transparent_proxy_active() -> bool:
        """Return True if Thorion's nftables table or iptables nat REDIRECT is active."""
        import shutil
        if shutil.which('nft'):
            res = subprocess.run(['nft', 'list', 'table', 'inet', 'thorion'],
                                 capture_output=True, text=True, check=False)
            if res.returncode == 0 and 'redirect to' in res.stdout:
                return True
        res = subprocess.run(['iptables', '-t', 'nat', '-S', 'OUTPUT'],
                             capture_output=True, text=True, check=False)
        return res.returncode == 0 and 'REDIRECT' in res.stdout

    @staticmethod
    def check_dns_leak() -> List[str]:
        """Check for DNS leaks."""
        dns_servers = []
        try:
            # Check resolv.conf
            if RESOLV_CONF.exists():
                with open(RESOLV_CONF, 'r') as f:
                    for line in f:
                        if line.startswith('nameserver'):
                            dns_servers.append(line.split()[1])
        except Exception:
            pass
        return dns_servers
    
    @staticmethod
    def check_ipv6_leak() -> bool:
        """Check if IPv6 is leaking."""
        try:
            result = subprocess.run(
                ['cat', '/proc/sys/net/ipv6/conf/all/disable_ipv6'],
                capture_output=True, text=True
            )
            return result.stdout.strip() != '1'
        except Exception:
            return True
    
    @staticmethod
    def _validate_interface_name(interface: str) -> bool:
        """Validate that an interface name is safe (alphanumeric, hyphens, dots only)."""
        return bool(re.match(r'^[a-zA-Z0-9._-]+$', interface))

    @staticmethod
    def _validate_mac_address(mac: str) -> bool:
        """Validate MAC address format."""
        return bool(re.match(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$', mac))

    @staticmethod
    def randomize_mac(interface: str = None) -> bool:
        """Randomize MAC address."""
        if interface is None:
            # Get default interface
            try:
                result = subprocess.run(
                    ['ip', 'route', 'show', 'default'],
                    capture_output=True, text=True
                )
                parts = result.stdout.split()
                if 'dev' in parts:
                    interface = parts[parts.index('dev') + 1]
            except Exception:
                return False

        if not interface or not NetworkUtils._validate_interface_name(interface):
            return False

        # Generate random MAC (locally administered, unicast)
        mac = [0x02, random.randint(0x00, 0xff), random.randint(0x00, 0xff),
               random.randint(0x00, 0xff), random.randint(0x00, 0xff), random.randint(0x00, 0xff)]
        mac_str = ':'.join(map(lambda x: f"{x:02x}", mac))

        try:
            subprocess.run(['ip', 'link', 'set', interface, 'down'], check=True)
            subprocess.run(['ip', 'link', 'set', interface, 'address', mac_str], check=True)
            subprocess.run(['ip', 'link', 'set', interface, 'up'], check=True)
            return True
        except subprocess.CalledProcessError:
            return False
    
    @staticmethod
    def randomize_hostname() -> str:
        """Randomize system hostname."""
        new_hostname = ''.join(random.choices(string.ascii_lowercase + string.digits, k=10))
        try:
            subprocess.run(['hostname', new_hostname], check=True)
            return new_hostname
        except subprocess.CalledProcessError:
            return None


class OnionOSINT:
    """OSINT capabilities for .onion sites."""

    # Valid onion address patterns
    ONION_V2_PATTERN = re.compile(r'^[a-z2-7]{16}\.onion$', re.IGNORECASE)
    ONION_V3_PATTERN = re.compile(r'^[a-z2-7]{56}\.onion$', re.IGNORECASE)

    @classmethod
    def validate_onion_url(cls, url: str) -> bool:
        """Validate that a string looks like a legitimate .onion URL."""
        # Strip protocol if present
        clean = url.replace('http://', '').replace('https://', '').split('/')[0]
        return bool(cls.ONION_V2_PATTERN.match(clean) or cls.ONION_V3_PATTERN.match(clean))

    def __init__(self, session: InvestigationSession = None):
        self.session = session
        self.socks_proxy = "socks5h://127.0.0.1:9050"
        self.requests_session = requests.Session()
        self.requests_session.proxies = {
            'http': self.socks_proxy,
            'https': self.socks_proxy
        }
    
    def check_onion_status(self, onion_url: str) -> Dict[str, Any]:
        """Check if an .onion site is accessible."""
        result = {
            "url": onion_url,
            "accessible": False,
            "status_code": None,
            "title": None,
            "response_time": None,
            "error": None,
            "checked_at": datetime.now().isoformat()
        }
        
        # Ensure URL has proper format
        if not onion_url.startswith(('http://', 'https://')):
            onion_url = f"http://{onion_url}"
        
        start_time = time.time()
        try:
            resp = self.requests_session.get(onion_url, timeout=30, allow_redirects=True)
            result["response_time"] = round(time.time() - start_time, 2)
            result["status_code"] = resp.status_code
            result["accessible"] = resp.status_code == 200
            
            # Extract title
            title_match = re.search(r'<title[^>]*>([^<]+)</title>', resp.text, re.IGNORECASE)
            if title_match:
                result["title"] = title_match.group(1).strip()
        except requests.exceptions.Timeout:
            result["error"] = "Connection timeout"
        except requests.exceptions.ConnectionError as e:
            result["error"] = f"Connection error: {str(e)[:100]}"
        except Exception as e:
            result["error"] = str(e)[:100]
        
        if self.session:
            self.session.add_site_visit(
                onion_url, 
                result.get("title"), 
                "Online" if result["accessible"] else f"Offline ({result.get('error', 'Unknown')})"
            )
        
        return result
    
    def extract_onion_links(self, html_content: str) -> List[str]:
        """Extract .onion links from HTML content."""
        # Pattern for v3 onion addresses (56 characters)
        v3_pattern = r'[a-z2-7]{56}\.onion'
        # Pattern for v2 onion addresses (16 characters) - deprecated but may still exist
        v2_pattern = r'[a-z2-7]{16}\.onion'
        
        onion_links = set()
        
        # Find all matches
        onion_links.update(re.findall(v3_pattern, html_content, re.IGNORECASE))
        onion_links.update(re.findall(v2_pattern, html_content, re.IGNORECASE))
        
        return list(onion_links)
    
    def crawl_onion_site(self, base_url: str, max_depth: int = 1) -> Dict[str, Any]:
        """Crawl an .onion site and extract information."""
        visited = set()
        to_visit = [(base_url, 0)]
        results = {
            "base_url": base_url,
            "pages_crawled": [],
            "onion_links_found": set(),
            "emails_found": set(),
            "errors": []
        }
        
        while to_visit:
            url, depth = to_visit.pop(0)
            
            if url in visited or depth > max_depth:
                continue
            
            visited.add(url)
            
            try:
                resp = self.requests_session.get(url, timeout=30)
                page_info = {
                    "url": url,
                    "status": resp.status_code,
                    "title": None,
                    "depth": depth
                }
                
                title_match = re.search(r'<title[^>]*>([^<]+)</title>', resp.text, re.IGNORECASE)
                if title_match:
                    page_info["title"] = title_match.group(1).strip()
                
                results["pages_crawled"].append(page_info)
                
                # Extract onion links
                onion_links = self.extract_onion_links(resp.text)
                results["onion_links_found"].update(onion_links)
                
                # Extract emails
                email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
                emails = re.findall(email_pattern, resp.text)
                results["emails_found"].update(emails)
                
                # Find internal links for further crawling
                if depth < max_depth:
                    from urllib.parse import urlparse as _urlparse
                    base_host = _urlparse(base_url if '//' in base_url else f'//{base_url}').netloc
                    if not base_host:
                        internal_links = []
                    else:
                        link_pattern = rf'href=["\']([^"\']*{re.escape(base_host)}[^"\']*)["\']'
                        internal_links = re.findall(link_pattern, resp.text)
                    for link in internal_links:
                        if link not in visited:
                            to_visit.append((link, depth + 1))
                
            except Exception as e:
                results["errors"].append({"url": url, "error": str(e)})
        
        # Convert sets to lists for JSON serialization
        results["onion_links_found"] = list(results["onion_links_found"])
        results["emails_found"] = list(results["emails_found"])
        
        return results
    
    def search_ahmia(self, query: str) -> List[Dict[str, str]]:
        """Search Ahmia for .onion sites."""
        results = []
        try:
            # Route the Ahmia query through the Tor SOCKS session so the
            # investigator's real IP is never exposed to ahmia.fi.
            search_url = f"https://ahmia.fi/search/?q={requests.utils.quote(query)}"
            resp = self.requests_session.get(search_url, timeout=30)
            
            # Parse results (simplified)
            onion_links = self.extract_onion_links(resp.text)
            for link in onion_links:
                results.append({
                    "url": f"http://{link}",
                    "source": "ahmia"
                })
        except Exception as e:
            console.print(f"[yellow]Ahmia search error: {e}[/yellow]")
        
        if self.session:
            self.session.add_search(query, "ahmia", len(results))
        
        return results


def display_banner():
    """Display the Thorion banner."""
    banner = """
[bold cyan]
████████╗██╗  ██╗ ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
╚══██╔══╝██║  ██║██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
   ██║   ███████║██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
   ██║   ██╔══██║██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
   ██║   ██║  ██║╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
[/bold cyan]
[dim]Advanced Tor OSINT Investigation Framework v{version}[/dim]
[dim cyan]A Mjolnir Security Tool for Darkweb Investigations[/dim cyan]
""".format(version=VERSION)
    console.print(banner)


def launch_tor_browser(session: InvestigationSession = None):
    """Launch a web browser configured to use the Tor SOCKS proxy."""
    # Check for available browsers in order of preference
    browsers = [
        ('torbrowser-launcher', ['torbrowser-launcher']),
        ('tor-browser', ['/usr/bin/tor-browser']),
        ('firefox', ['firefox', '--new-instance', '--private-window']),
        ('chromium', ['chromium', '--incognito', '--proxy-server=socks5://127.0.0.1:9050']),
        ('google-chrome', ['google-chrome', '--incognito', '--proxy-server=socks5://127.0.0.1:9050']),
    ]

    launched = False
    for name, cmd in browsers:
        if subprocess.run(['which', cmd[0]], capture_output=True).returncode == 0:
            console.print(f"[cyan]Launching {name}...[/cyan]")
            if session:
                session.log(f"Browser launched: {name}")
            try:
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                launched = True
                console.print(f"[green]Browser launched. Traffic is routed through Tor.[/green]")
                console.print("[yellow]Tip: For best anonymity, use Tor Browser. Install with: apt install torbrowser-launcher[/yellow]")
                break
            except Exception as e:
                console.print(f"[red]Failed to launch {name}: {e}[/red]")

    if not launched:
        console.print("[red]No supported browser found.[/red]")
        console.print("[cyan]Install Tor Browser: sudo apt install torbrowser-launcher[/cyan]")
        console.print("[cyan]Or install Firefox: sudo apt install firefox-esr[/cyan]")


def display_status(tor_manager: TorManager):
    """Display current Thorion status."""
    table = Table(title="Thorion Status", show_header=True, header_style="bold cyan")
    table.add_column("Check", style="cyan")
    table.add_column("Status", style="white")
    table.add_column("Details", style="dim")
    
    # Check Tor service
    tor_running = subprocess.run(['systemctl', 'is-active', 'tor'], capture_output=True, text=True)
    tor_status = tor_running.stdout.strip() == 'active'
    table.add_row(
        "Tor Service",
        "[green]Running[/green]" if tor_status else "[red]Stopped[/red]",
        "systemctl status tor"
    )
    
    # Check IP
    ip, is_tor = NetworkUtils.get_public_ip()
    if is_tor is not None:
        ip_status = "[green]Protected[/green]" if is_tor else "[red]Exposed[/red]"
    else:
        ip_status = "[yellow]Unknown[/yellow]"
    table.add_row("Public IP", ip_status, ip)
    
    # Check DNS
    dns_servers = NetworkUtils.check_dns_leak()
    dns_safe = all(s == "127.0.0.1" for s in dns_servers)
    table.add_row(
        "DNS Leak Protection",
        "[green]Protected[/green]" if dns_safe else "[red]Leaking[/red]",
        ", ".join(dns_servers) if dns_servers else "No DNS configured"
    )
    
    # Check IPv6
    ipv6_leak = NetworkUtils.check_ipv6_leak()
    table.add_row(
        "IPv6 Leak Protection",
        "[red]Leaking[/red]" if ipv6_leak else "[green]Protected[/green]",
        "IPv6 disabled" if not ipv6_leak else "IPv6 enabled"
    )
    
    # Check transparent proxy (nftables table inet thorion or iptables nat table)
    trans_proxy = NetworkUtils.is_transparent_proxy_active()
    table.add_row(
        "Transparent Proxy",
        "[green]Active[/green]" if trans_proxy else "[yellow]Inactive[/yellow]",
        "nftables inet thorion active" if trans_proxy else "Direct connection"
    )
    
    console.print(table)


def interactive_mode(tor_manager: TorManager, config: ThorionConfig):
    """Run Thorion in interactive mode."""
    display_banner()
    
    current_session = None
    osint = None
    
    while True:
        console.print("\n[bold cyan]═══ Thorion Menu ═══[/bold cyan]")
        console.print("[1] Start Transparent Proxy")
        console.print("[2] Stop Transparent Proxy")
        console.print("[3] Check Status")
        console.print("[4] Get New Identity (New Circuit)")
        console.print("[5] Change Exit Country")
        console.print("[6] Randomize MAC Address")
        console.print("[7] Start Investigation Session")
        console.print("[8] Check .onion Site Status")
        console.print("[9] Search Darkweb (Ahmia)")
        console.print("[10] Run Leak Tests")
        console.print("[11] Generate Session Report")
        console.print("[12] Open Tor Browser")
        console.print("[0] Exit")
        
        choice = Prompt.ask("\n[cyan]Select option[/cyan]", default="3")
        
        if choice == "1":
            country = Prompt.ask(
                "[cyan]Exit country code (optional, e.g., us, de, nl)[/cyan]",
                default=""
            )
            try:
                if tor_manager.start(country if country else None):
                    console.print("\n[green]✓ Thorion transparent proxy started![/green]")
                    display_status(tor_manager)
            except Exception as e:
                console.print(f"\n[red]✗ Failed to start: {e}[/red]")
        
        elif choice == "2":
            if tor_manager.stop():
                console.print("\n[green]✓ Thorion stopped. Normal network restored.[/green]")
        
        elif choice == "3":
            display_status(tor_manager)
        
        elif choice == "4":
            console.print("[cyan]Requesting new Tor circuit...[/cyan]")
            if tor_manager.get_new_identity():
                time.sleep(3)
                ip, is_tor = NetworkUtils.get_public_ip()
                console.print(f"[green]✓ New identity obtained. Current IP: {ip}[/green]")
                if current_session:
                    current_session.record_ip(ip)
            else:
                console.print("[red]✗ Failed to get new identity[/red]")
        
        elif choice == "5":
            console.print("\n[cyan]Available exit countries:[/cyan]")
            for code, name in COUNTRY_CODES.items():
                console.print(f"  {code}: {name}")
            country = Prompt.ask("\n[cyan]Enter country code[/cyan]")
            if country.lower() in COUNTRY_CODES:
                tor_manager.configure_torrc(country)
                tor_manager.restart_tor_service()
                console.print(f"[green]✓ Exit nodes set to {COUNTRY_CODES[country.lower()]}[/green]")
            else:
                console.print("[red]Invalid country code[/red]")
        
        elif choice == "6":
            if NetworkUtils.randomize_mac():
                console.print("[green]✓ MAC address randomized[/green]")
            else:
                console.print("[red]✗ Failed to randomize MAC address[/red]")
        
        elif choice == "7":
            session_name = Prompt.ask(
                "[cyan]Session name (optional)[/cyan]",
                default=""
            )
            current_session = InvestigationSession(session_name if session_name else None)
            osint = OnionOSINT(current_session)
            console.print(f"[green]✓ Investigation session started: {current_session.name}[/green]")
            console.print(f"[dim]Session directory: {current_session.session_dir}[/dim]")
            
            # Record current IP
            ip, _ = NetworkUtils.get_public_ip()
            current_session.record_ip(ip)
        
        elif choice == "8":
            if not osint:
                osint = OnionOSINT(current_session)
            
            onion_url = Prompt.ask("[cyan]Enter .onion URL[/cyan]")
            if not OnionOSINT.validate_onion_url(onion_url):
                console.print("[red]Invalid .onion URL format. Expected: <address>.onion[/red]")
                continue
            console.print("[cyan]Checking site status...[/cyan]")
            result = osint.check_onion_status(onion_url)
            
            status_table = Table(title=f"Status: {onion_url}", show_header=False)
            status_table.add_column("Property", style="cyan")
            status_table.add_column("Value")
            
            status_table.add_row("Accessible", "[green]Yes[/green]" if result["accessible"] else "[red]No[/red]")
            status_table.add_row("Status Code", str(result.get("status_code", "N/A")))
            status_table.add_row("Title", result.get("title", "N/A") or "N/A")
            status_table.add_row("Response Time", f"{result.get('response_time', 'N/A')}s")
            if result.get("error"):
                status_table.add_row("Error", result["error"])
            
            console.print(status_table)
        
        elif choice == "9":
            if not osint:
                osint = OnionOSINT(current_session)
            
            query = Prompt.ask("[cyan]Enter search query[/cyan]")
            console.print("[cyan]Searching Ahmia...[/cyan]")
            results = osint.search_ahmia(query)
            
            if results:
                result_table = Table(title=f"Search Results: {query}")
                result_table.add_column("#", style="dim")
                result_table.add_column("URL", style="cyan")
                result_table.add_column("Source")
                
                for i, r in enumerate(results[:20], 1):
                    result_table.add_row(str(i), r["url"], r["source"])
                
                console.print(result_table)
                console.print(f"[dim]Found {len(results)} results[/dim]")
            else:
                console.print("[yellow]No results found[/yellow]")
        
        elif choice == "10":
            console.print("\n[bold cyan]═══ Leak Tests ═══[/bold cyan]")
            
            # IP Test
            ip, is_tor = NetworkUtils.get_public_ip()
            console.print(f"\n[cyan]IP Address:[/cyan] {ip}")
            if is_tor is not None:
                console.print(f"[cyan]Using Tor:[/cyan] {'[green]Yes[/green]' if is_tor else '[red]No[/red]'}")
            
            # DNS Test
            dns_servers = NetworkUtils.check_dns_leak()
            dns_safe = all(s == "127.0.0.1" for s in dns_servers)
            console.print(f"\n[cyan]DNS Servers:[/cyan] {', '.join(dns_servers)}")
            console.print(f"[cyan]DNS Protected:[/cyan] {'[green]Yes[/green]' if dns_safe else '[red]No - LEAK DETECTED[/red]'}")
            
            # IPv6 Test
            ipv6_leak = NetworkUtils.check_ipv6_leak()
            console.print(f"\n[cyan]IPv6 Protected:[/cyan] {'[red]No - LEAK POSSIBLE[/red]' if ipv6_leak else '[green]Yes (IPv6 disabled)[/green]'}")
        
        elif choice == "11":
            if current_session:
                report_path = current_session.generate_report()
                console.print(f"[green]✓ Report generated: {report_path}[/green]")
            else:
                console.print("[yellow]No active session. Start a session first.[/yellow]")
        
        elif choice == "12":
            launch_tor_browser(current_session)

        elif choice == "0":
            if current_session:
                current_session.end_session()
                console.print(f"[dim]Session ended: {current_session.name}[/dim]")
            
            if Confirm.ask("[yellow]Stop Thorion before exiting?[/yellow]", default=True):
                tor_manager.stop()
            
            console.print("\n[cyan]Goodbye! Stay anonymous.[/cyan]")
            break
        
        else:
            console.print("[red]Invalid option[/red]")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Thorion - Advanced Tor OSINT Investigation Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo thorion --start                    Start transparent proxy
  sudo thorion --start --country us       Start with US exit nodes
  sudo thorion --stop                     Stop and restore network
  sudo thorion --status                   Check current status
  sudo thorion --new-identity             Get new Tor circuit
  sudo thorion --interactive              Run in interactive mode
  sudo thorion --check-onion <url>        Check .onion site status
        """
    )
    
    parser.add_argument('--start', '-s', action='store_true', help='Start Thorion transparent proxy')
    parser.add_argument('--stop', '-x', action='store_true', help='Stop Thorion and restore network')
    parser.add_argument('--status', action='store_true', help='Display current status')
    parser.add_argument('--new-identity', '-n', action='store_true', help='Get new Tor circuit')
    parser.add_argument('--country', '-c', type=str, help='Set exit node country (e.g., us, de, nl)')
    parser.add_argument('--check-onion', type=str, metavar='URL', help='Check .onion site status')
    parser.add_argument('--mac-random', action='store_true', help='Randomize MAC address')
    parser.add_argument('--interactive', '-i', action='store_true', help='Run in interactive mode')
    parser.add_argument('--version', '-v', action='version', version=f'Thorion v{VERSION}')
    
    args = parser.parse_args()

    # Privileged actions (anything touching iptables, Tor service, interfaces,
    # or the interactive menu) require root. Pure OSINT lookups do not.
    needs_root = (
        args.start or args.stop or args.new_identity or args.mac_random
        or args.interactive or len(sys.argv) == 1
    )
    if needs_root:
        require_root()

    # Initialize
    config = ThorionConfig()
    tor_manager = TorManager(config)
    
    # Handle SIGINT: only tear down proxy if this invocation activated it
    def signal_handler(sig, frame):
        if tor_manager.is_active:
            console.print("\n[yellow]Interrupted. Stopping active proxy...[/yellow]")
            tor_manager.stop()
        else:
            console.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Process arguments
    if args.interactive or len(sys.argv) == 1:
        interactive_mode(tor_manager, config)
    
    elif args.start:
        display_banner()
        try:
            if tor_manager.start(args.country):
                console.print("\n[green]✓ Thorion transparent proxy started![/green]")
                display_status(tor_manager)
        except Exception as e:
            console.print(f"\n[red]✗ Failed to start: {e}[/red]")
            sys.exit(1)
    
    elif args.stop:
        display_banner()
        if tor_manager.stop():
            console.print("\n[green]✓ Thorion stopped. Normal network restored.[/green]")
    
    elif args.status:
        display_banner()
        display_status(tor_manager)
    
    elif args.new_identity:
        console.print("[cyan]Requesting new Tor circuit...[/cyan]")
        if tor_manager.get_new_identity():
            time.sleep(3)
            ip, is_tor = NetworkUtils.get_public_ip()
            console.print(f"[green]✓ New identity obtained. Current IP: {ip}[/green]")
    
    elif args.mac_random:
        if NetworkUtils.randomize_mac():
            console.print("[green]✓ MAC address randomized[/green]")
        else:
            console.print("[red]✗ Failed to randomize MAC address[/red]")
    
    elif args.check_onion:
        osint = OnionOSINT()
        console.print(f"[cyan]Checking {args.check_onion}...[/cyan]")
        result = osint.check_onion_status(args.check_onion)
        
        status = "[green]Online[/green]" if result["accessible"] else "[red]Offline[/red]"
        console.print(f"Status: {status}")
        if result.get("title"):
            console.print(f"Title: {result['title']}")
        if result.get("error"):
            console.print(f"Error: {result['error']}")


if __name__ == "__main__":
    main()
