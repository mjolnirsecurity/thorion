#!/usr/bin/env python3
"""
Thorion Utilities Module

Provides utility functions for:
- Network operations
- System configuration
- Evidence collection
- Report generation
"""

import os
import sys
import json
import time
import shutil
import socket
import struct
import hashlib
import html as html_module
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any, Tuple
from dataclasses import dataclass

try:
    from rich.console import Console
    from rich.table import Table
except ImportError:
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'rich', '--break-system-packages', '-q'], check=True)
    from rich.console import Console
    from rich.table import Table

console = Console()


@dataclass
class NetworkInterface:
    """Represents a network interface."""
    name: str
    mac_address: str
    ipv4_address: Optional[str] = None
    ipv6_address: Optional[str] = None
    is_up: bool = False
    is_wireless: bool = False


class SystemUtils:
    """System-level utility functions."""
    
    @staticmethod
    def is_root() -> bool:
        """Check if running as root."""
        return os.geteuid() == 0
    
    @staticmethod
    def get_distro_info() -> Dict[str, str]:
        """Get Linux distribution information."""
        info = {
            'name': 'Unknown',
            'version': 'Unknown',
            'id': 'unknown'
        }
        
        try:
            if Path('/etc/os-release').exists():
                with open('/etc/os-release', 'r') as f:
                    for line in f:
                        if line.startswith('NAME='):
                            info['name'] = line.split('=')[1].strip().strip('"')
                        elif line.startswith('VERSION='):
                            info['version'] = line.split('=')[1].strip().strip('"')
                        elif line.startswith('ID='):
                            info['id'] = line.split('=')[1].strip().strip('"')
        except Exception:
            pass
        
        return info
    
    @staticmethod
    def check_command_exists(command: str) -> bool:
        """Check if a command exists in PATH."""
        return shutil.which(command) is not None
    
    @staticmethod
    def get_service_status(service: str) -> str:
        """Get systemd service status."""
        try:
            result = subprocess.run(
                ['systemctl', 'is-active', service],
                capture_output=True, text=True
            )
            return result.stdout.strip()
        except Exception:
            return 'unknown'
    
    @staticmethod
    def get_network_interfaces() -> List[NetworkInterface]:
        """Get list of network interfaces."""
        interfaces = []
        
        try:
            # Get interface names
            result = subprocess.run(
                ['ip', '-o', 'link', 'show'],
                capture_output=True, text=True
            )
            
            for line in result.stdout.splitlines():
                parts = line.split(':')
                if len(parts) >= 2:
                    name = parts[1].strip().split('@')[0]
                    if name == 'lo':
                        continue
                    
                    # Get MAC address
                    mac_match = subprocess.run(
                        ['cat', f'/sys/class/net/{name}/address'],
                        capture_output=True, text=True
                    )
                    mac = mac_match.stdout.strip() if mac_match.returncode == 0 else 'unknown'
                    
                    # Check if wireless
                    is_wireless = Path(f'/sys/class/net/{name}/wireless').exists()
                    
                    # Get IP addresses
                    ip_result = subprocess.run(
                        ['ip', 'addr', 'show', name],
                        capture_output=True, text=True
                    )
                    
                    ipv4 = None
                    ipv6 = None
                    is_up = 'UP' in ip_result.stdout
                    
                    for ip_line in ip_result.stdout.splitlines():
                        ip_line = ip_line.strip()
                        if ip_line.startswith('inet '):
                            ipv4 = ip_line.split()[1].split('/')[0]
                        elif ip_line.startswith('inet6 '):
                            ipv6 = ip_line.split()[1].split('/')[0]
                    
                    interfaces.append(NetworkInterface(
                        name=name,
                        mac_address=mac,
                        ipv4_address=ipv4,
                        ipv6_address=ipv6,
                        is_up=is_up,
                        is_wireless=is_wireless
                    ))
        except Exception as e:
            console.print(f"[yellow]Error getting interfaces: {e}[/yellow]")
        
        return interfaces
    
    @staticmethod
    def get_default_interface() -> Optional[str]:
        """Get the default network interface."""
        try:
            result = subprocess.run(
                ['ip', 'route', 'show', 'default'],
                capture_output=True, text=True
            )
            parts = result.stdout.split()
            if 'dev' in parts:
                return parts[parts.index('dev') + 1]
            return None
        except Exception:
            return None
    
    @staticmethod
    def change_mac_address(interface: str, new_mac: str = None) -> Tuple[bool, str]:
        """Change MAC address of an interface."""
        import random
        
        if new_mac is None:
            # Generate random locally administered unicast MAC
            mac_bytes = [0x02, random.randint(0x00, 0xff), random.randint(0x00, 0xff),
                        random.randint(0x00, 0xff), random.randint(0x00, 0xff), random.randint(0x00, 0xff)]
            new_mac = ':'.join(f'{b:02x}' for b in mac_bytes)
        
        try:
            # Bring interface down
            subprocess.run(['ip', 'link', 'set', interface, 'down'], check=True)
            
            # Change MAC
            subprocess.run(['ip', 'link', 'set', interface, 'address', new_mac], check=True)
            
            # Bring interface up
            subprocess.run(['ip', 'link', 'set', interface, 'up'], check=True)
            
            return True, new_mac
        except subprocess.CalledProcessError as e:
            return False, str(e)
    
    @staticmethod
    def change_hostname(new_hostname: str = None) -> Tuple[bool, str]:
        """Change system hostname."""
        import random
        import string
        
        if new_hostname is None:
            new_hostname = ''.join(random.choices(string.ascii_lowercase + string.digits, k=10))
        
        try:
            subprocess.run(['hostname', new_hostname], check=True)
            
            # Also update /etc/hostname if possible
            try:
                with open('/etc/hostname', 'w') as f:
                    f.write(new_hostname + '\n')
            except PermissionError:
                pass
            
            return True, new_hostname
        except subprocess.CalledProcessError as e:
            return False, str(e)


class TorUtils:
    """Tor-specific utility functions."""
    
    @staticmethod
    def get_tor_user() -> Optional[str]:
        """Get the Tor user name."""
        for user in ['debian-tor', 'tor', '_tor']:
            try:
                import pwd
                pwd.getpwnam(user)
                return user
            except KeyError:
                continue
        return None
    
    @staticmethod
    def get_tor_uid() -> int:
        """Get the Tor user UID."""
        user = TorUtils.get_tor_user()
        if user:
            import pwd
            return pwd.getpwnam(user).pw_uid
        return 0
    
    @staticmethod
    def is_tor_running() -> bool:
        """Check if Tor service is running."""
        return SystemUtils.get_service_status('tor') == 'active'
    
    @staticmethod
    def get_tor_version() -> Optional[str]:
        """Get Tor version."""
        try:
            result = subprocess.run(['tor', '--version'], capture_output=True, text=True)
            if result.returncode == 0:
                # Parse version from output like "Tor version 0.4.7.10."
                for line in result.stdout.splitlines():
                    if 'Tor version' in line:
                        return line.split()[-1].rstrip('.')
        except Exception:
            pass
        return None
    
    @staticmethod
    def get_circuit_info() -> List[Dict]:
        """Get current Tor circuit information using stem."""
        circuits = []
        try:
            from stem.control import Controller
            with Controller.from_port(port=9051) as controller:
                controller.authenticate()
                for circ in controller.get_circuits():
                    if circ.status == 'BUILT':
                        circuits.append({
                            'id': circ.id,
                            'status': circ.status,
                            'path': [r[0] for r in circ.path],
                            'purpose': circ.purpose
                        })
        except Exception as e:
            console.print(f"[yellow]Could not get circuit info: {e}[/yellow]")
        return circuits
    
    @staticmethod
    def get_exit_node_info() -> Optional[Dict]:
        """Get information about current exit node."""
        try:
            from stem.control import Controller
            with Controller.from_port(port=9051) as controller:
                controller.authenticate()
                
                # Get a built circuit
                for circ in controller.get_circuits():
                    if circ.status == 'BUILT' and circ.path:
                        exit_fp = circ.path[-1][0]
                        exit_relay = controller.get_network_status(exit_fp)
                        
                        if exit_relay:
                            return {
                                'fingerprint': exit_fp,
                                'nickname': exit_relay.nickname,
                                'address': exit_relay.address,
                                'or_port': exit_relay.or_port,
                                'flags': list(exit_relay.flags)
                            }
        except Exception:
            pass
        return None


class EvidenceCollector:
    """Collect and hash evidence for forensic purposes."""
    
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = []
    
    def _hash_file(self, filepath: Path) -> Dict[str, str]:
        """Calculate multiple hashes for a file."""
        hashes = {
            'md5': hashlib.md5(),
            'sha1': hashlib.sha1(),
            'sha256': hashlib.sha256()
        }
        
        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                for h in hashes.values():
                    h.update(chunk)
        
        return {name: h.hexdigest() for name, h in hashes.items()}
    
    def save_text(self, content: str, filename: str, description: str = "") -> Path:
        """Save text content as evidence."""
        filepath = self.output_dir / filename
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
        
        entry = {
            'filename': filename,
            'type': 'text',
            'description': description,
            'size': filepath.stat().st_size,
            'hashes': self._hash_file(filepath),
            'collected_at': datetime.now().isoformat()
        }
        self.manifest.append(entry)
        
        return filepath
    
    def save_binary(self, data: bytes, filename: str, description: str = "") -> Path:
        """Save binary data as evidence."""
        filepath = self.output_dir / filename
        with open(filepath, 'wb') as f:
            f.write(data)
        
        entry = {
            'filename': filename,
            'type': 'binary',
            'description': description,
            'size': len(data),
            'hashes': self._hash_file(filepath),
            'collected_at': datetime.now().isoformat()
        }
        self.manifest.append(entry)
        
        return filepath
    
    def save_json(self, data: Any, filename: str, description: str = "") -> Path:
        """Save JSON data as evidence."""
        filepath = self.output_dir / filename
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2, default=str)
        
        entry = {
            'filename': filename,
            'type': 'json',
            'description': description,
            'size': filepath.stat().st_size,
            'hashes': self._hash_file(filepath),
            'collected_at': datetime.now().isoformat()
        }
        self.manifest.append(entry)
        
        return filepath
    
    def copy_file(self, source: Path, description: str = "") -> Optional[Path]:
        """Copy a file as evidence."""
        if not source.exists():
            return None
        
        dest = self.output_dir / source.name
        shutil.copy2(source, dest)
        
        entry = {
            'filename': source.name,
            'type': 'file',
            'original_path': str(source),
            'description': description,
            'size': dest.stat().st_size,
            'hashes': self._hash_file(dest),
            'collected_at': datetime.now().isoformat()
        }
        self.manifest.append(entry)
        
        return dest
    
    def generate_manifest(self) -> Path:
        """Generate evidence manifest file."""
        manifest_path = self.output_dir / 'manifest.json'
        
        manifest_data = {
            'collection_date': datetime.now().isoformat(),
            'total_items': len(self.manifest),
            'items': self.manifest
        }
        
        with open(manifest_path, 'w') as f:
            json.dump(manifest_data, f, indent=2)
        
        return manifest_path


class ReportGenerator:
    """Generate investigation reports in various formats."""
    
    def __init__(self, output_dir: Path):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_markdown_report(self, data: Dict[str, Any], template: str = "default") -> Path:
        """Generate a Markdown investigation report."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"report_{timestamp}.md"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            f.write("# Thorion Investigation Report\n\n")
            f.write(f"**Generated:** {datetime.now().isoformat()}\n\n")
            f.write("---\n\n")
            
            # Session information
            if 'session' in data:
                session = data['session']
                f.write("## Session Information\n\n")
                f.write(f"- **Session Name:** {session.get('name', 'N/A')}\n")
                f.write(f"- **Started:** {session.get('started', 'N/A')}\n")
                f.write(f"- **Ended:** {session.get('ended', 'Ongoing')}\n\n")
            
            # Sites investigated
            if 'sites' in data:
                f.write("## Sites Investigated\n\n")
                for site in data['sites']:
                    status = "🟢 Online" if site.get('status') == 'online' else "🔴 Offline"
                    f.write(f"### {site.get('url', 'Unknown')}\n\n")
                    f.write(f"- **Status:** {status}\n")
                    f.write(f"- **Title:** {site.get('title', 'N/A')}\n")
                    f.write(f"- **Response Time:** {site.get('response_time', 'N/A')}s\n")
                    f.write(f"- **Technologies:** {', '.join(site.get('technologies', [])) or 'N/A'}\n\n")
            
            # Searches performed
            if 'searches' in data:
                f.write("## Searches Performed\n\n")
                f.write("| Query | Engine | Results | Time |\n")
                f.write("|-------|--------|---------|------|\n")
                for search in data['searches']:
                    f.write(f"| {search.get('query', 'N/A')} | {search.get('engine', 'N/A')} | ")
                    f.write(f"{search.get('results_count', 0)} | {search.get('timestamp', 'N/A')[:19]} |\n")
                f.write("\n")
            
            # Evidence collected
            if 'evidence' in data:
                f.write("## Evidence Collected\n\n")
                for item in data['evidence']:
                    f.write(f"### {item.get('filename', 'Unknown')}\n\n")
                    f.write(f"- **Type:** {item.get('type', 'N/A')}\n")
                    f.write(f"- **Description:** {item.get('description', 'N/A')}\n")
                    if 'hashes' in item:
                        f.write(f"- **SHA256:** `{item['hashes'].get('sha256', 'N/A')}`\n")
                    f.write("\n")
            
            # IOCs found
            if 'iocs' in data:
                f.write("## Indicators of Compromise (IOCs)\n\n")
                iocs = data['iocs']
                
                if iocs.get('bitcoin_addresses'):
                    f.write("### Bitcoin Addresses\n\n")
                    for addr in iocs['bitcoin_addresses'][:10]:
                        f.write(f"- `{addr}`\n")
                    f.write("\n")
                
                if iocs.get('emails'):
                    f.write("### Email Addresses\n\n")
                    for email in iocs['emails'][:20]:
                        f.write(f"- `{email}`\n")
                    f.write("\n")
                
                if iocs.get('onion_urls'):
                    f.write("### Onion URLs Discovered\n\n")
                    for url in iocs['onion_urls'][:20]:
                        f.write(f"- `{url}`\n")
                    f.write("\n")
            
            f.write("---\n\n")
            f.write("*Report generated by Thorion - Mjolnir Security*\n")
        
        return filepath
    
    def generate_json_report(self, data: Dict[str, Any]) -> Path:
        """Generate a JSON investigation report."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"report_{timestamp}.json"
        filepath = self.output_dir / filename
        
        report_data = {
            'report_type': 'thorion_investigation',
            'generated_at': datetime.now().isoformat(),
            'tool_version': '1.0.0',
            'data': data
        }
        
        with open(filepath, 'w') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        return filepath
    
    @staticmethod
    def _esc(value: Any) -> str:
        """Escape a value for safe HTML insertion."""
        return html_module.escape(str(value)) if value else "N/A"

    def generate_html_report(self, data: Dict[str, Any]) -> Path:
        """Generate an HTML investigation report."""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"report_{timestamp}.html"
        filepath = self.output_dir / filename

        esc = self._esc

        html_template = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Thorion Investigation Report</title>
    <style>
        :root {{
            --bg-primary: #0d1117;
            --bg-secondary: #161b22;
            --text-primary: #c9d1d9;
            --text-secondary: #8b949e;
            --accent-cyan: #58a6ff;
            --accent-green: #3fb950;
            --accent-red: #f85149;
            --border-color: #30363d;
        }}
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        header {{
            text-align: center;
            padding: 2rem 0;
            border-bottom: 1px solid var(--border-color);
            margin-bottom: 2rem;
        }}
        h1 {{
            color: var(--accent-cyan);
            font-size: 2.5rem;
            margin-bottom: 0.5rem;
        }}
        h2 {{
            color: var(--accent-cyan);
            font-size: 1.5rem;
            margin: 2rem 0 1rem 0;
            padding-bottom: 0.5rem;
            border-bottom: 1px solid var(--border-color);
        }}
        h3 {{
            color: var(--text-primary);
            font-size: 1.2rem;
            margin: 1.5rem 0 0.5rem 0;
        }}
        .subtitle {{
            color: var(--text-secondary);
        }}
        .card {{
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 1.5rem;
            margin: 1rem 0;
        }}
        .status-online {{
            color: var(--accent-green);
        }}
        .status-offline {{
            color: var(--accent-red);
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 1rem 0;
        }}
        th, td {{
            text-align: left;
            padding: 0.75rem;
            border-bottom: 1px solid var(--border-color);
        }}
        th {{
            background: var(--bg-secondary);
            color: var(--accent-cyan);
        }}
        code {{
            background: var(--bg-secondary);
            padding: 0.2rem 0.5rem;
            border-radius: 4px;
            font-family: 'Fira Code', monospace;
            font-size: 0.9rem;
        }}
        .ioc-list {{
            list-style: none;
        }}
        .ioc-list li {{
            padding: 0.5rem 0;
            border-bottom: 1px solid var(--border-color);
        }}
        footer {{
            text-align: center;
            padding: 2rem 0;
            margin-top: 3rem;
            border-top: 1px solid var(--border-color);
            color: var(--text-secondary);
        }}
        .mjolnir-logo {{
            color: var(--accent-cyan);
            font-weight: bold;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>⚡ Thorion Investigation Report</h1>
            <p class="subtitle">Generated: {timestamp}</p>
        </header>
        
        <main>
            {content}
        </main>
        
        <footer>
            <p>Report generated by <span class="mjolnir-logo">Thorion</span> - A Mjolnir Security Tool</p>
        </footer>
    </div>
</body>
</html>"""
        
        # Build content sections
        content_parts = []
        
        # Session info
        if 'session' in data:
            session = data['session']
            content_parts.append(f"""
            <section>
                <h2>Session Information</h2>
                <div class="card">
                    <p><strong>Session Name:</strong> {esc(session.get('name', 'N/A'))}</p>
                    <p><strong>Started:</strong> {esc(session.get('started', 'N/A'))}</p>
                    <p><strong>Ended:</strong> {esc(session.get('ended', 'Ongoing'))}</p>
                </div>
            </section>
            """)
        
        # Sites
        if 'sites' in data:
            sites_html = ""
            for site in data['sites']:
                status_class = "status-online" if site.get('status') == 'online' else "status-offline"
                status_icon = "Online" if site.get('status') == 'online' else "Offline"
                sites_html += f"""
                <div class="card">
                    <h3>{esc(site.get('url', 'Unknown'))}</h3>
                    <p><strong>Status:</strong> <span class="{status_class}">{status_icon} {esc(site.get('status', 'Unknown'))}</span></p>
                    <p><strong>Title:</strong> {esc(site.get('title', 'N/A'))}</p>
                    <p><strong>Response Time:</strong> {esc(site.get('response_time', 'N/A'))}s</p>
                </div>
                """
            content_parts.append(f"""
            <section>
                <h2>🌐 Sites Investigated</h2>
                {sites_html}
            </section>
            """)
        
        # IOCs
        if 'iocs' in data:
            iocs = data['iocs']
            iocs_html = ""
            
            if iocs.get('onion_urls'):
                iocs_html += "<h3>Onion URLs</h3><ul class='ioc-list'>"
                for url in iocs['onion_urls'][:15]:
                    iocs_html += f"<li><code>{esc(url)}</code></li>"
                iocs_html += "</ul>"

            if iocs.get('emails'):
                iocs_html += "<h3>Email Addresses</h3><ul class='ioc-list'>"
                for email in iocs['emails'][:15]:
                    iocs_html += f"<li><code>{esc(email)}</code></li>"
                iocs_html += "</ul>"

            if iocs.get('bitcoin_addresses'):
                iocs_html += "<h3>Bitcoin Addresses</h3><ul class='ioc-list'>"
                for addr in iocs['bitcoin_addresses'][:10]:
                    iocs_html += f"<li><code>{esc(addr)}</code></li>"
                iocs_html += "</ul>"
            
            if iocs_html:
                content_parts.append(f"""
                <section>
                    <h2>🔍 Indicators of Compromise</h2>
                    <div class="card">
                        {iocs_html}
                    </div>
                </section>
                """)
        
        content = "\n".join(content_parts)
        html = html_template.format(
            timestamp=datetime.now().isoformat(),
            content=content
        )
        
        with open(filepath, 'w') as f:
            f.write(html)
        
        return filepath


def display_system_info():
    """Display system information in a formatted table."""
    table = Table(title="System Information", show_header=False)
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    
    distro = SystemUtils.get_distro_info()
    table.add_row("Distribution", f"{distro['name']} {distro['version']}")
    
    interfaces = SystemUtils.get_network_interfaces()
    default_iface = SystemUtils.get_default_interface()
    
    for iface in interfaces:
        status = "[green]UP[/green]" if iface.is_up else "[red]DOWN[/red]"
        iface_type = "📶" if iface.is_wireless else "🔌"
        is_default = " (default)" if iface.name == default_iface else ""
        table.add_row(
            f"Interface: {iface.name}{is_default}",
            f"{iface_type} {status} | MAC: {iface.mac_address} | IPv4: {iface.ipv4_address or 'N/A'}"
        )
    
    # Tor info
    tor_running = TorUtils.is_tor_running()
    tor_version = TorUtils.get_tor_version()
    table.add_row("Tor Service", f"[green]Running[/green] v{tor_version}" if tor_running else "[red]Stopped[/red]")
    
    console.print(table)


if __name__ == "__main__":
    console.print("[bold cyan]Thorion Utilities Module Test[/bold cyan]")
    display_system_info()
