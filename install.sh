#!/bin/bash
#
# ████████╗██╗  ██╗ ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
# ╚══██╔══╝██║  ██║██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
#    ██║   ███████║██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
#    ██║   ██╔══██║██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
#    ██║   ██║  ██║╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
#    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
#
# Thorion Installation Script
# A Mjolnir Security Tool for Darkweb OSINT Investigations
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Installation paths
INSTALL_DIR="/opt/thorion"
BIN_LINK="/usr/local/bin/thorion"
CONFIG_DIR="$HOME/.thorion"

echo -e "${CYAN}"
cat << "EOF"
████████╗██╗  ██╗ ██████╗ ██████╗ ██╗ ██████╗ ███╗   ██╗
╚══██╔══╝██║  ██║██╔═══██╗██╔══██╗██║██╔═══██╗████╗  ██║
   ██║   ███████║██║   ██║██████╔╝██║██║   ██║██╔██╗ ██║
   ██║   ██╔══██║██║   ██║██╔══██╗██║██║   ██║██║╚██╗██║
   ██║   ██║  ██║╚██████╔╝██║  ██║██║╚██████╔╝██║ ╚████║
   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝ ╚═════╝ ╚═╝  ╚═══╝
                                                         
       Advanced Tor OSINT Investigation Framework
              A Mjolnir Security Tool v1.0.0
EOF
echo -e "${NC}"

# Check for root
if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}"
    exit 1
fi

echo -e "${CYAN}[*] Starting Thorion installation...${NC}"
echo ""

# Detect distribution
if [ -f /etc/os-release ]; then
    . /etc/os-release
    DISTRO=$ID
    echo -e "${GREEN}[+] Detected distribution: $DISTRO${NC}"
else
    echo -e "${YELLOW}[!] Could not detect distribution, assuming Debian-based${NC}"
    DISTRO="debian"
fi

# Install system dependencies
echo -e "${CYAN}[*] Installing system dependencies...${NC}"

case $DISTRO in
    "kali"|"debian"|"ubuntu"|"linuxmint"|"parrot")
        apt-get update -qq
        apt-get install -y tor nftables iptables python3 python3-pip curl wget net-tools \
            python3-flask python3-yaml python3-requests python3-socks python3-rich python3-stem python3-bs4
        ;;
    "arch"|"manjaro")
        pacman -Sy --noconfirm tor iptables python python-pip curl wget net-tools
        ;;
    "fedora"|"centos"|"rhel")
        dnf install -y tor iptables python3 python3-pip curl wget net-tools
        ;;
    *)
        echo -e "${YELLOW}[!] Unknown distribution, attempting generic install${NC}"
        apt-get update -qq 2>/dev/null || yum update -q 2>/dev/null || pacman -Sy 2>/dev/null
        apt-get install -y tor iptables python3 python3-pip 2>/dev/null || \
        yum install -y tor iptables python3 python3-pip 2>/dev/null || \
        pacman -S --noconfirm tor iptables python python-pip 2>/dev/null
        ;;
esac

echo -e "${GREEN}[+] System dependencies installed${NC}"

# Install Python dependencies
echo -e "${CYAN}[*] Installing Python dependencies...${NC}"

pip3 install --break-system-packages -q \
    rich \
    requests \
    stem \
    beautifulsoup4 \
    PySocks \
    Flask \
    PyYAML \
    2>/dev/null || \
pip3 install -q \
    rich \
    requests \
    stem \
    beautifulsoup4 \
    PySocks \
    Flask \
    PyYAML

echo -e "${GREEN}[+] Python dependencies installed${NC}"

# Create installation directory
echo -e "${CYAN}[*] Setting up installation directory...${NC}"

if [ -d "$INSTALL_DIR" ]; then
    echo -e "${YELLOW}[!] Existing installation found, updating...${NC}"
    rm -rf "$INSTALL_DIR"
fi

mkdir -p "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR/osint"
mkdir -p "$INSTALL_DIR/utils"
mkdir -p "$INSTALL_DIR/core"
mkdir -p "$INSTALL_DIR/reports"
mkdir -p "$INSTALL_DIR/sessions"

# Copy files
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cp "$SCRIPT_DIR/thorion.py" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/ragnarok.py" "$INSTALL_DIR/"
cp "$SCRIPT_DIR/osint/"*.py "$INSTALL_DIR/osint/" 2>/dev/null || true
cp "$SCRIPT_DIR/utils/"*.py "$INSTALL_DIR/utils/" 2>/dev/null || true

# Copy the Ragnarok package (engine, server, templates, static, playbooks)
cp -r "$SCRIPT_DIR/ragnarok" "$INSTALL_DIR/"

# Create __init__.py files
touch "$INSTALL_DIR/__init__.py"
touch "$INSTALL_DIR/osint/__init__.py"
touch "$INSTALL_DIR/utils/__init__.py"
touch "$INSTALL_DIR/core/__init__.py"

# Make main scripts executable
chmod +x "$INSTALL_DIR/thorion.py"
chmod +x "$INSTALL_DIR/ragnarok.py"

# Create command symlinks
echo -e "${CYAN}[*] Creating command symlinks...${NC}"
rm -f "$BIN_LINK"
ln -s "$INSTALL_DIR/thorion.py" "$BIN_LINK"
rm -f "/usr/local/bin/ragnarok"
ln -s "$INSTALL_DIR/ragnarok.py" "/usr/local/bin/ragnarok"

echo -e "${GREEN}[+] Symlinks created: $BIN_LINK, /usr/local/bin/ragnarok${NC}"

# Install the Ragnarok desktop shortcut (runs as current user, delegates Tor ops via sudoers)
echo -e "${CYAN}[*] Installing desktop shortcut...${NC}"
DESKTOP_FILE="/usr/share/applications/ragnarok.desktop"
cat > "$DESKTOP_FILE" << DESKTOP
[Desktop Entry]
Version=1.0
Type=Application
Name=Ragnarok
GenericName=Security Audit, VA & Forensics Orchestrator
Comment=Launch the Ragnarok web orchestrator
Icon=security-high
Terminal=true
Categories=Security;Network;System;
Keywords=tor;osint;forensics;darkweb;audit;onion;va;nuclei;nmap;
Exec=sh -c '/usr/local/bin/ragnarok; echo; echo "[Ragnarok stopped - press Enter to close]"; read _'
DESKTOP
chmod 644 "$DESKTOP_FILE"

# Configure scoped passwordless sudo for Thorion proxy control + drop Desktop shortcut
if [ -n "$SUDO_USER" ] && [ "$SUDO_USER" != "root" ]; then
    SUDOERS_TMP="$(mktemp)"
    echo "$SUDO_USER ALL=(root) NOPASSWD: $INSTALL_DIR/thorion.py *" > "$SUDOERS_TMP"
    if visudo -cf "$SUDOERS_TMP" >/dev/null 2>&1; then
        install -m 440 "$SUDOERS_TMP" /etc/sudoers.d/ragnarok
        echo -e "${GREEN}[+] Scoped sudoers rule installed at /etc/sudoers.d/ragnarok${NC}"
    fi
    rm -f "$SUDOERS_TMP"

    USER_DESKTOP="$(getent passwd "$SUDO_USER" | cut -d: -f6)/Desktop"
    if [ -d "$USER_DESKTOP" ]; then
        cp "$DESKTOP_FILE" "$USER_DESKTOP/ragnarok.desktop"
        chown "$SUDO_USER": "$USER_DESKTOP/ragnarok.desktop" 2>/dev/null || true
        chmod +x "$USER_DESKTOP/ragnarok.desktop" 2>/dev/null || true
    fi
fi

echo -e "${GREEN}[+] Desktop shortcut installed${NC}"

# Create config directory for user
echo -e "${CYAN}[*] Setting up configuration directory...${NC}"
mkdir -p "$CONFIG_DIR"
mkdir -p "$CONFIG_DIR/sessions"
mkdir -p "$CONFIG_DIR/reports"
mkdir -p "$CONFIG_DIR/logs"

# Set permissions
chmod 700 "$CONFIG_DIR"

# Configure Tor service
echo -e "${CYAN}[*] Configuring Tor service...${NC}"

# Enable Tor service
systemctl enable tor 2>/dev/null || true

# Add control port to torrc if not present
if ! grep -q "ControlPort 9051" /etc/tor/torrc 2>/dev/null; then
    echo "" >> /etc/tor/torrc
    echo "# Added by Thorion installer" >> /etc/tor/torrc
    echo "ControlPort 9051" >> /etc/tor/torrc
fi

echo -e "${GREEN}[+] Tor configured${NC}"

# Create uninstall script
echo -e "${CYAN}[*] Creating uninstall script...${NC}"

cat > "$INSTALL_DIR/uninstall.sh" << 'UNINSTALL'
#!/bin/bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[!] This script must be run as root${NC}"
    exit 1
fi

echo -e "${CYAN}[*] Uninstalling Thorion...${NC}"

# Remove symlinks
rm -f /usr/local/bin/thorion
rm -f /usr/local/bin/ragnarok

# Remove desktop shortcut & sudoers rule
rm -f /usr/share/applications/ragnarok.desktop
rm -f /etc/sudoers.d/ragnarok

# Remove installation directory
rm -rf /opt/thorion

echo -e "${GREEN}[+] Thorion uninstalled${NC}"
echo -e "${CYAN}[*] User configuration at ~/.thorion was preserved${NC}"
echo -e "${CYAN}[*] To remove all data: rm -rf ~/.thorion${NC}"
UNINSTALL

chmod +x "$INSTALL_DIR/uninstall.sh"

echo ""
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}[✓] Thorion installation complete!${NC}"
echo -e "${GREEN}════════════════════════════════════════════════════════════${NC}"
echo ""
echo -e "${CYAN}Ragnarok (web orchestrator):${NC}"
echo -e "  ${GREEN}sudo ragnarok${NC}                 - Launch web UI (pick a playbook or run all)"
echo -e "  ${GREEN}Applications > Ragnarok${NC}       - Or use the desktop shortcut"
echo ""
echo -e "${CYAN}Thorion engine (CLI):${NC}"
echo -e "  ${GREEN}sudo thorion --interactive${NC}    - Run in interactive mode"
echo -e "  ${GREEN}sudo thorion --start${NC}          - Start transparent proxy"
echo -e "  ${GREEN}sudo thorion --start -c us${NC}    - Start with US exit nodes"
echo -e "  ${GREEN}sudo thorion --stop${NC}           - Stop and restore network"
echo -e "  ${GREEN}sudo thorion --status${NC}         - Check current status"
echo -e "  ${GREEN}sudo thorion --new-identity${NC}   - Get new Tor circuit"
echo -e "  ${GREEN}sudo thorion --help${NC}           - Show all options"
echo ""
echo -e "${CYAN}Uninstall:${NC}"
echo -e "  ${GREEN}sudo /opt/thorion/uninstall.sh${NC}"
echo ""
echo -e "${YELLOW}[!] Remember: Always use Thorion responsibly and legally${NC}"
echo -e "${YELLOW}[!] Thorion is designed for legitimate OSINT investigations${NC}"
echo ""
