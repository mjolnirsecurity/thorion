#!/usr/bin/env python3
"""
Ragnarok launcher.

Starts the local Ragnarok web server and opens a browser to it. This is the
target of the desktop shortcut.

    sudo ./ragnarok.py                 # start on 127.0.0.1:7559 and open browser
    sudo ./ragnarok.py --port 8800     # custom port
    ./ragnarok.py --no-browser         # start without opening a browser

Torify playbooks change host networking and need root; OSINT-only playbooks do
not. Run with sudo to enable the full pipeline.
"""

import os
import sys
import json
import argparse
import threading
import subprocess
import webbrowser
from pathlib import Path

# Ensure the repo root (this file's directory) is importable.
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
             |___/   Security Audit & Forensics Orchestrator
"""


def load_config() -> dict:
    """Reuse Thorion's config (socks/control ports) if present."""
    try:
        if CONFIG_FILE.exists():
            with open(CONFIG_FILE) as f:
                return json.load(f)
    except Exception:
        pass
    return {}


def _open_browser(url: str):
    """Open the browser. Under sudo, open it as the invoking user so it is not
    a root-owned browser session."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            subprocess.Popen(["sudo", "-u", sudo_user, "xdg-open", url],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
                        help="bind address (default 127.0.0.1; localhost only is recommended)")
    parser.add_argument("--port", type=int, default=7559, help="port (default 7559)")
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser")
    args = parser.parse_args()

    try:
        from ragnarok.server import serve
    except ImportError as e:
        print(f"[!] Missing dependency: {e}\n"
              f"    Install with: pip3 install flask pyyaml requests PySocks --break-system-packages")
        sys.exit(1)

    print(BANNER)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Not running as root: torify playbooks will be disabled.")
        print("    Re-run with sudo for the full pipeline.\n")

    url = f"http://{args.host}:{args.port}/"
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
