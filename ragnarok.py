#!/usr/bin/env python3
"""
Ragnarok launcher.

Starts the local Ragnarok web server on 127.0.0.1:7559 as the current user
(no root needed for the web UI or browser) and opens the browser. Privileged
Tor firewall actions delegate cleanly to Thorion via `/etc/sudoers.d/ragnarok`.

    ragnarok                       # start on 127.0.0.1:7559 and open browser
    ragnarok --port 8800           # custom port
    ragnarok --no-browser          # headless / SSH port-forward mode
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

CONFIG_FILE = Path.home() / ".thorion" / "config.json"

BANNER = r"""
  ____                                  _
 |  _ \ __ _  __ _ _ __   __ _ _ __ ___ | | __
 | |_) / _` |/ _` | '_ \ / _` | '__/ _ \| |/ /
 |  _ < (_| | (_| | | | | (_| | | | (_) |   <
 |_| \_\__,_|\__, |_| |_|\__,_|_|  \___/|_|\_\
             |___/   Security Audit, VA & Forensics Orchestrator
"""


def load_config() -> dict:
    try:
        if CONFIG_FILE.exists():
            with open(CONFIG_FILE) as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


def _open_browser(url: str):
    """Open the browser in the active desktop session."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root" and hasattr(os, "geteuid") and os.geteuid() == 0:
        env_args = []
        for var in ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY"):
            val = os.environ.get(var)
            if val:
                env_args.append(f"{var}={val}")
        try:
            subprocess.Popen(
                ["sudo", "-u", sudo_user, "env", *env_args, "xdg-open", url],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    if shutil.which("xdg-open"):
        try:
            subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except Exception:
            pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Ragnarok web orchestrator")
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=7559, help="port (default 7559)")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/"

    # If Ragnarok is already running on this port, just open the browser to it.
    if _port_open(args.host, args.port):
        print(f"[*] Ragnarok is already running at {url}")
        if not args.no_browser:
            _open_browser(url)
        return

    try:
        from ragnarok.server import serve
    except ImportError as e:
        print(f"[!] Missing dependency: {e}\n"
              f"    Install with: sudo apt-get install -y python3-flask python3-yaml python3-requests python3-socks")
        sys.exit(1)

    print(BANNER)
    print(f"[*] Ragnarok serving at {url}")
    print("[*] Press Ctrl+C to stop.\n")

    if not args.no_browser:
        threading.Timer(1.2, lambda: _open_browser(url)).start()

    try:
        serve(host=args.host, port=args.port, config=load_config())
    except KeyboardInterrupt:
        print("\n[*] Ragnarok stopped.")


if __name__ == "__main__":
    main()
