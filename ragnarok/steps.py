#!/usr/bin/env python3
"""
Ragnarok step handlers.

Each handler takes (RunContext, params) and returns a StepResult. Handlers are
registered with the @step("name") decorator and referenced from playbooks via
their `uses:` field.

Design notes
------------
* Privileged steps (torify) shell out to the hardened Thorion CLI rather than
  re-implementing iptables here, so there is one code path for the kill switch.
* The ".onion -> clearnet IP" step does NOT pretend an onion address resolves
  to an IP. It performs real leak detection: it inspects response headers, the
  page body, and common misconfiguration endpoints for a public IP that a
  badly configured hidden service exposes. No leak means no IP, which is the
  correct and expected outcome for a well-configured service.
* Network steps (ping, nmap) act on the *leaked clearnet IP*, over the normal
  network, and are clearly flagged as non-anonymized actions that require
  authorization for the target.
"""

from __future__ import annotations

import os
import re
import sys
import json
import time
import socket
import hashlib
import ipaddress
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from .engine import step, StepResult, RunContext

# Make the repo-root packages (utils/, osint/, thorion.py) importable.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

THORION_CLI = _REPO_ROOT / "thorion.py"

DEFAULT_SOCKS_PORT = 9050


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _socks_port(ctx: RunContext) -> int:
    return int(ctx.config.get("tor_socks_port", DEFAULT_SOCKS_PORT))


def _socks_session(ctx: RunContext) -> requests.Session:
    port = _socks_port(ctx)
    s = requests.Session()
    s.proxies = {
        "http": f"socks5h://127.0.0.1:{port}",
        "https": f"socks5h://127.0.0.1:{port}",
    }
    s.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:102.0) "
                      "Gecko/20100101 Firefox/102.0",
    })
    return s


def _normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return url
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}"
                      r"(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.\-]+)")


def _write_evidence(ctx: RunContext, name: str, content: Any, binary: bool = False) -> str:
    path = ctx.evidence_dir / name
    mode = "wb" if binary else "w"
    if binary:
        with open(path, mode) as f:
            f.write(content)
    else:
        with open(path, mode, encoding="utf-8") as f:
            f.write(content if isinstance(content, str) else json.dumps(content, indent=2, default=str))
    return str(path)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Tor / torify steps
# ---------------------------------------------------------------------------

@step("tor.start")
def tor_start(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Start the Thorion transparent proxy (torify the host)."""
    if not _is_root():
        return StepResult(status="error",
                          summary="Torify requires root. Launch Ragnarok with elevated privileges.")
    if not THORION_CLI.exists():
        return StepResult(status="error", summary=f"Thorion CLI not found at {THORION_CLI}")

    cmd = [sys.executable, str(THORION_CLI), "--start"]
    country = params.get("country")
    if country:
        cmd += ["--country", str(country)]

    logs = [f"$ {' '.join(cmd)}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return StepResult(status="error", summary="Tor start timed out after 180s", logs=logs)

    logs += (proc.stdout or "").splitlines()[-10:]
    if proc.returncode != 0:
        logs += (proc.stderr or "").splitlines()[-10:]
        return StepResult(status="error", summary="Failed to start transparent proxy", logs=logs)

    ip, is_tor = _tor_public_ip(ctx)
    data = {"tor_active": True}
    if ip:
        data["tor_ip"] = ip
        data["tor_confirmed"] = bool(is_tor)
    summary = "Transparent proxy active"
    if ip:
        summary += f" (exit IP {ip}{', confirmed Tor' if is_tor else ''})"
    return StepResult(status="ok", summary=summary, data=data, logs=logs)


@step("tor.stop")
def tor_stop(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    if not _is_root():
        return StepResult(status="error", summary="Stopping the proxy requires root.")
    cmd = [sys.executable, str(THORION_CLI), "--stop"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    status = "ok" if proc.returncode == 0 else "error"
    return StepResult(status=status,
                      summary="Transparent proxy stopped, network restored" if status == "ok"
                              else "Failed to stop proxy",
                      data={"tor_active": False},
                      logs=(proc.stdout or "").splitlines()[-8:])


@step("tor.new_identity")
def tor_new_identity(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    if not _is_root():
        return StepResult(status="warn", summary="New identity requested without root; may fail.")
    proc = subprocess.run([sys.executable, str(THORION_CLI), "--new-identity"],
                          capture_output=True, text=True, timeout=60)
    time.sleep(2)
    ip, is_tor = _tor_public_ip(ctx)
    data = {"tor_ip": ip} if ip else {}
    return StepResult(status="ok" if proc.returncode == 0 else "warn",
                      summary=f"New circuit requested{f'; exit IP now {ip}' if ip else ''}",
                      data=data)


@step("tor.status")
def tor_status(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Report whether Tor is running and the current exit IP."""
    try:
        active = subprocess.run(["systemctl", "is-active", "tor"],
                                capture_output=True, text=True).stdout.strip() == "active"
    except Exception:
        active = False
    ip, is_tor = _tor_public_ip(ctx)
    logs = [f"tor service active: {active}", f"exit IP: {ip or 'unknown'}", f"confirmed Tor: {is_tor}"]
    if not ip:
        return StepResult(status="warn", summary="Tor exit IP could not be determined",
                          data={"tor_active": active}, logs=logs)
    return StepResult(status="ok",
                      summary=f"Tor {'active' if active else 'inactive'}, exit IP {ip}"
                              f"{' (confirmed)' if is_tor else ''}",
                      data={"tor_active": active, "tor_ip": ip, "tor_confirmed": bool(is_tor)},
                      logs=logs)


def _tor_public_ip(ctx: RunContext):
    """Return (ip, is_tor) via the SOCKS proxy, or (None, None) on failure."""
    s = _socks_session(ctx)
    try:
        r = s.get("https://check.torproject.org/api/ip", timeout=20)
        d = r.json()
        return d.get("IP"), d.get("IsTor")
    except Exception:
        pass
    try:
        r = s.get("https://api.ipify.org?format=json", timeout=20)
        return r.json().get("ip"), None
    except Exception:
        return None, None


# ---------------------------------------------------------------------------
# Onion reconnaissance
# ---------------------------------------------------------------------------

@step("onion.reachability")
def onion_reachability(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Probe an .onion service over Tor (the anonymized equivalent of a ping)."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="error", summary="No onion URL provided.")
    timeout = int(params.get("timeout", 30))

    s = _socks_session(ctx)
    logs = [f"GET {url} via socks5h://127.0.0.1:{_socks_port(ctx)}"]
    start = time.time()
    try:
        r = s.get(url, timeout=timeout, allow_redirects=True)
    except requests.exceptions.ConnectionError as e:
        return StepResult(status="warn",
                          summary="Onion unreachable (connection error). Is the proxy up?",
                          data={"onion_url": url, "onion_reachable": False},
                          logs=logs + [str(e)[:200]])
    except requests.exceptions.Timeout:
        return StepResult(status="warn", summary=f"Onion timed out after {timeout}s",
                          data={"onion_url": url, "onion_reachable": False}, logs=logs)
    except Exception as e:
        return StepResult(status="error", summary=f"Probe failed: {e}",
                          data={"onion_url": url, "onion_reachable": False}, logs=logs)

    elapsed = round(time.time() - start, 2)
    title = None
    m = re.search(r"<title[^>]*>([^<]+)</title>", r.text, re.IGNORECASE)
    if m:
        title = m.group(1).strip()[:200]

    headers = dict(r.headers)
    html_path = _write_evidence(ctx, "onion_page.html", r.text)
    hdr_path = _write_evidence(ctx, "onion_headers.json", headers)

    data = {
        "onion_url": url,
        "onion_reachable": r.status_code == 200,
        "onion_status_code": r.status_code,
        "onion_title": title,
        "onion_headers": headers,
        "onion_html": r.text,
        "onion_server": headers.get("Server"),
    }
    logs += [f"status {r.status_code} in {elapsed}s", f"title: {title or 'n/a'}",
             f"server: {headers.get('Server', 'n/a')}"]
    return StepResult(status="ok" if r.status_code == 200 else "warn",
                      summary=f"{url} -> HTTP {r.status_code}"
                              f"{f' ({title})' if title else ''} in {elapsed}s",
                      data=data, artifacts=[html_path, hdr_path], logs=logs)


# Headers that commonly leak an origin / backend address.
_LEAKY_HEADERS = [
    "location", "content-location", "x-forwarded-for", "x-real-ip",
    "x-forwarded-host", "x-backend-server", "x-served-by", "via",
    "x-powered-by", "server", "x-aspnet-version", "x-cache",
]


@step("onion.leak_scan")
def onion_leak_scan(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Detect a clearnet IP leaked by a misconfigured hidden service.

    Looks at response headers, the page body, and a few well-known
    misconfiguration endpoints (e.g. Apache mod_status at /server-status).
    Private/reserved addresses are ignored; only globally routable IPs are
    reported as candidates. The first candidate is published to the run
    context as `leaked_ip` for downstream network steps.
    """
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="error", summary="No onion URL provided.")

    html = ctx.context.get("onion_html")
    headers = ctx.context.get("onion_headers")
    s = _socks_session(ctx)

    logs: List[str] = []
    if html is None or headers is None:
        try:
            r = s.get(url, timeout=30, allow_redirects=True)
            html, headers = r.text, dict(r.headers)
        except Exception as e:
            return StepResult(status="warn",
                              summary="Could not fetch onion for leak analysis.",
                              logs=[str(e)[:200]])

    candidates: Dict[str, List[str]] = {}   # ip -> list of sources
    host_candidates: set = set()

    def _add(ip: str, source: str):
        if _is_public_ip(ip):
            candidates.setdefault(ip, [])
            if source not in candidates[ip]:
                candidates[ip].append(source)

    # 1) Headers
    for k, v in (headers or {}).items():
        if k.lower() in _LEAKY_HEADERS:
            for ip in _IPV4_RE.findall(str(v)):
                _add(ip, f"header:{k}")
            logs.append(f"header {k}: {str(v)[:120]}")

    # 2) Body: IPs and non-onion hostnames
    for ip in _IPV4_RE.findall(html or ""):
        _add(ip, "body")
    for host in _HOST_RE.findall(html or ""):
        if not host.endswith(".onion") and "." in host:
            host_candidates.add(host.lower())

    # 3) Misconfiguration endpoints over Tor
    for probe in ("/server-status", "/server-info", "/status", "/phpinfo.php"):
        try:
            pr = s.get(url.rstrip("/") + probe, timeout=20)
            if pr.status_code == 200 and pr.text:
                found = _IPV4_RE.findall(pr.text)
                for ip in found:
                    _add(ip, f"probe:{probe}")
                if found:
                    logs.append(f"{probe} -> {len(found)} IP(s) in response")
                    _write_evidence(ctx, f"probe_{probe.strip('/').replace('/', '_')}.txt", pr.text[:20000])
        except Exception:
            continue

    leak_report = {
        "onion_url": url,
        "analyzed_at": datetime.now().isoformat(),
        "public_ip_candidates": [{"ip": ip, "sources": src} for ip, src in candidates.items()],
        "clearnet_host_candidates": sorted(host_candidates),
    }
    report_path = _write_evidence(ctx, "leak_report.json", leak_report)

    if not candidates:
        return StepResult(
            status="warn",
            summary="No clearnet IP leak detected. Service appears properly configured.",
            data={"leaked_ip": None, "leaked_ip_candidates": [],
                  "leaked_hosts": sorted(host_candidates)},
            artifacts=[report_path],
            logs=logs + ["no globally-routable IP found in headers, body, or probes"],
        )

    ips = list(candidates)
    primary = ips[0]
    return StepResult(
        status="ok",
        summary=f"Possible clearnet leak: {primary} "
                f"({len(ips)} candidate IP(s) via {', '.join(sorted({s.split(':')[0] for v in candidates.values() for s in v}))})",
        data={"leaked_ip": primary,
              "leaked_ip_candidates": [{"ip": ip, "sources": candidates[ip]} for ip in ips],
              "leaked_hosts": sorted(host_candidates)},
        artifacts=[report_path],
        logs=logs + [f"candidate {ip} via {', '.join(candidates[ip])}" for ip in ips],
    )


# ---------------------------------------------------------------------------
# Network steps (act on the leaked clearnet IP, non-anonymized)
# ---------------------------------------------------------------------------

@step("net.ping")
def net_ping(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """ICMP-ping a clearnet target (direct, non-anonymized)."""
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to ping.")
    count = str(int(params.get("count", 3)))
    try:
        proc = subprocess.run(["ping", "-c", count, "-W", "2", str(target)],
                              capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return StepResult(status="warn", summary="`ping` not available on this host.")
    except subprocess.TimeoutExpired:
        return StepResult(status="warn", summary=f"Ping to {target} timed out.")
    out = proc.stdout or ""
    path = _write_evidence(ctx, f"ping_{target}.txt", out)
    reachable = proc.returncode == 0
    rtt = None
    m = re.search(r"=\s*[\d.]+/([\d.]+)/", out)
    if m:
        rtt = m.group(1)
    return StepResult(status="ok" if reachable else "warn",
                      summary=f"{target} {'reachable' if reachable else 'no ICMP reply'}"
                              f"{f', avg {rtt} ms' if rtt else ''} (direct)",
                      data={"ping_reachable": reachable, "ping_target": str(target)},
                      artifacts=[path],
                      logs=out.splitlines()[-6:])


@step("net.nmap")
def net_nmap(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Service/version scan of a clearnet target with nmap (direct, non-anonymized).

    Requires authorization for the target. Only runs when a target IP exists.
    """
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to scan.")

    from shutil import which
    if which("nmap") is None:
        return StepResult(status="warn",
                          summary="nmap is not installed; skipping scan.",
                          data={"nmap_target": str(target)})

    xml_path = ctx.evidence_dir / f"nmap_{target}.xml"
    cmd = ["nmap", "-Pn", "-sV"]
    if params.get("top_ports"):
        cmd += ["--top-ports", str(int(params["top_ports"]))]
    elif params.get("ports"):
        cmd += ["-p", str(params["ports"])]
    else:
        cmd += ["--top-ports", "1000"]
    cmd += ["-oX", str(xml_path), str(target)]

    logs = [f"$ {' '.join(cmd)}", "NOTE: direct, non-anonymized scan; authorization required"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=int(params.get("timeout", 600)))
    except subprocess.TimeoutExpired:
        return StepResult(status="warn", summary=f"nmap scan of {target} timed out.", logs=logs)

    txt_path = _write_evidence(ctx, f"nmap_{target}.txt", proc.stdout or "")
    open_ports = _parse_nmap_xml(xml_path)
    logs += (proc.stdout or "").splitlines()[-15:]
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"nmap {target}: {len(open_ports)} open port(s) "
                f"[{', '.join(str(p['port']) for p in open_ports[:10])}]" if open_ports
                else f"nmap {target}: no open ports found",
        data={"nmap_target": str(target), "open_ports": open_ports},
        artifacts=[str(xml_path), txt_path],
        logs=logs,
    )


def _parse_nmap_xml(xml_path: Path) -> List[Dict[str, Any]]:
    ports: List[Dict[str, Any]] = []
    if not xml_path.exists():
        return ports
    try:
        import xml.etree.ElementTree as ET
        root = ET.parse(xml_path).getroot()
        for port in root.iter("port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                svc = port.find("service")
                ports.append({
                    "port": int(port.get("portid")),
                    "protocol": port.get("protocol"),
                    "service": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                })
    except Exception:
        pass
    return ports


# ---------------------------------------------------------------------------
# Forensics / reporting
# ---------------------------------------------------------------------------

@step("forensics.collect")
def forensics_collect(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Hash every evidence artifact into a manifest and build HTML+JSON reports."""
    # 1) Hash all evidence files into a manifest.
    manifest_items = []
    for p in sorted(ctx.evidence_dir.glob("**/*")):
        if p.is_file():
            try:
                manifest_items.append({
                    "filename": str(p.relative_to(ctx.evidence_dir)),
                    "size": p.stat().st_size,
                    "sha256": _sha256(p),
                    "collected_at": datetime.now().isoformat(),
                })
            except Exception:
                continue
    manifest = {
        "run": ctx.run_dir.name,
        "playbook": ctx.playbook.id,
        "collected_at": datetime.now().isoformat(),
        "total_items": len(manifest_items),
        "items": manifest_items,
    }
    manifest_path = ctx.run_dir / "manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, default=str)

    # 2) Build reports from the accumulated context, reusing Thorion's
    #    ReportGenerator so Ragnarok and Thorion emit the same report shape.
    report_data = _context_to_report(ctx)
    artifacts = [str(manifest_path)]
    report_paths: Dict[str, str] = {}
    try:
        from utils.helpers import ReportGenerator
        rg = ReportGenerator(ctx.run_dir)
        html_path = rg.generate_html_report(report_data)
        json_path = rg.generate_json_report(report_data)
        report_paths = {"html": str(html_path), "json": str(json_path)}
        artifacts += [str(html_path), str(json_path)]
    except Exception as e:
        return StepResult(status="warn",
                          summary=f"Evidence hashed ({len(manifest_items)} items); "
                                  f"report generation failed: {e}",
                          data={"manifest": str(manifest_path)},
                          artifacts=artifacts)

    return StepResult(
        status="ok",
        summary=f"Collected {len(manifest_items)} evidence item(s); report written.",
        data={"manifest": str(manifest_path), "report_html": report_paths.get("html"),
              "report_json": report_paths.get("json")},
        artifacts=artifacts,
        logs=[f"manifest: {manifest_path}", f"report: {report_paths.get('html')}"],
    )


def _context_to_report(ctx: RunContext) -> Dict[str, Any]:
    c = ctx.context
    sites = []
    if c.get("onion_url"):
        sites.append({
            "url": c.get("onion_url"),
            "status": "online" if c.get("onion_reachable") else "offline",
            "title": c.get("onion_title"),
            "response_time": None,
            "technologies": [c["onion_server"]] if c.get("onion_server") else [],
        })
    iocs: Dict[str, List[str]] = {}
    cand = [x["ip"] for x in c.get("leaked_ip_candidates", [])]
    if cand:
        iocs["ipv4_addresses"] = cand
    if c.get("onion_url"):
        iocs["onion_urls"] = [c["onion_url"].replace("http://", "").replace("https://", "")]
    if c.get("leaked_hosts"):
        iocs["clearnet_hosts"] = c["leaked_hosts"]
    return {
        "session": {
            "name": f"{ctx.playbook.name} ({ctx.run_dir.name})",
            "started": ctx.started,
            "ended": datetime.now().isoformat(),
        },
        "sites": sites,
        "iocs": iocs,
    }


# ---------------------------------------------------------------------------
# Debug / test steps (not used by the default playbooks)
# ---------------------------------------------------------------------------

@step("debug.set_context")
def debug_set_context(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Inject arbitrary key/values into the run context (for tests)."""
    return StepResult(status="ok", summary=f"Set {len(params)} context key(s): {', '.join(params)}",
                      data=dict(params))


@step("debug.echo")
def debug_echo(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return StepResult(status="ok", summary=str(params.get("message", "")))
