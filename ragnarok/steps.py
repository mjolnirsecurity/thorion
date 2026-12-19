#!/usr/bin/env python3
"""
Ragnarok step handlers.

Each handler takes (RunContext, params) and returns a StepResult. Handlers are
registered with the @step("name") decorator and referenced from playbooks via
their `uses:` field.

Design notes
------------
* Privileged steps (tor.start, tor.stop, tor.new_identity) shell out to the
  hardened Thorion CLI (using `sudo -n` when Ragnarok runs as an unprivileged
  user with `/etc/sudoers.d/ragnarok`), so Flask and the browser never need to
  run as root.
* `.onion` security audit steps (`onion.opsec_audit`, `onion.leak_scan`,
  `onion.crawl_iocs`, `onion.nuclei`, `forensics.screenshot`) operate strictly
  over the Tor SOCKS5h proxy (`127.0.0.1:9050`).
* Direct network steps (`net.ping`, `net.nmap`) act only on a discovered leaked
  clearnet IP AFTER transparent proxy teardown and only when explicitly opted
  in (`allow_direct_scan`), for authorized targets only.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from .engine import RunContext, StepResult, step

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


def _thorion_cmd(*args: str) -> List[str]:
    """Build command to invoke thorion.py, using `sudo -n` if not root."""
    base = [str(THORION_CLI), *args]
    if _is_root():
        return [sys.executable, *base]
    return ["sudo", "-n", str(THORION_CLI), *args]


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
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) "
                      "Gecko/20100101 Firefox/128.0",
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
    path.parent.mkdir(parents=True, exist_ok=True)
    if binary:
        with open(path, "wb") as f:
            f.write(content)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content if isinstance(content, str) else json.dumps(content, indent=2, default=str))
    return str(path)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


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


def _transparent_public_ip():
    """Direct request (no SOCKS) to verify transparent proxy routing."""
    try:
        r = requests.get("https://check.torproject.org/api/ip", timeout=15)
        d = r.json()
        return d.get("IP"), d.get("IsTor")
    except Exception:
        return None, None


def _is_transparent_active() -> bool:
    if shutil.which("nft"):
        res = subprocess.run(["nft", "list", "table", "inet", "thorion"],
                             capture_output=True, text=True, check=False)
        if res.returncode == 0 and "redirect to" in res.stdout:
            return True
    res = subprocess.run(["iptables", "-t", "nat", "-S", "OUTPUT"],
                         capture_output=True, text=True, check=False)
    return res.returncode == 0 and "REDIRECT" in res.stdout


# ---------------------------------------------------------------------------
# Tor / torify steps
# ---------------------------------------------------------------------------

@step("tor.start")
def tor_start(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Start the Thorion transparent proxy (torify the host via nftables)."""
    if not THORION_CLI.exists():
        return StepResult(status="error", summary=f"Thorion CLI not found at {THORION_CLI}")

    args = ["--start"]
    country = params.get("country")
    if country:
        args += ["--country", str(country)]
    cmd = _thorion_cmd(*args)

    logs = [f"$ {' '.join(cmd)}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return StepResult(status="error", summary="Tor start timed out after 180s", logs=logs)

    logs += (proc.stdout or "").splitlines()[-10:]
    if proc.returncode != 0:
        logs += (proc.stderr or "").splitlines()[-10:]
        hint = " (check /etc/sudoers.d/ragnarok or run with sudo)" if not _is_root() else ""
        return StepResult(status="error", summary=f"Failed to start transparent proxy{hint}", logs=logs)

    ip, is_tor = _transparent_public_ip()
    if not ip:
        ip, is_tor = _tor_public_ip(ctx)
    data = {"tor_active": True, "transparent_proxy": _is_transparent_active()}
    if ip:
        data["tor_ip"] = ip
        data["tor_confirmed"] = bool(is_tor)
    summary = "Transparent proxy active"
    if ip:
        summary += f" (exit IP {ip}{', confirmed Tor' if is_tor else ''})"
    return StepResult(status="ok", summary=summary, data=data, logs=logs)


@step("tor.stop")
def tor_stop(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    cmd = _thorion_cmd("--stop")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    status = "ok" if proc.returncode == 0 else "error"
    return StepResult(
        status=status,
        summary="Transparent proxy stopped, direct network restored" if status == "ok"
                else "Failed to stop proxy",
        data={"tor_active": False, "transparent_proxy": False},
        logs=(proc.stdout or proc.stderr or "").splitlines()[-8:],
    )


@step("tor.new_identity")
def tor_new_identity(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    proc = subprocess.run(_thorion_cmd("--new-identity"),
                          capture_output=True, text=True, timeout=60)
    time.sleep(2)
    ip, _ = _tor_public_ip(ctx)
    data = {"tor_ip": ip} if ip else {}
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"New circuit requested{f'; exit IP now {ip}' if ip else ''}",
        data=data,
    )


@step("tor.status")
def tor_status(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Report Tor daemon status, transparent proxy state, and exit IP."""
    try:
        active = subprocess.run(["systemctl", "is-active", "tor"],
                                capture_output=True, text=True).stdout.strip() == "active"
    except Exception:
        active = False

    trans_active = _is_transparent_active()
    if trans_active:
        ip, is_tor = _transparent_public_ip()
        mode = "transparent"
    else:
        ip, is_tor = _tor_public_ip(ctx)
        mode = "socks5h"

    logs = [
        f"tor service active: {active}",
        f"transparent proxy active: {trans_active}",
        f"exit IP ({mode}): {ip or 'unknown'}",
        f"confirmed Tor: {is_tor}",
    ]
    if not ip:
        return StepResult(
            status="warn",
            summary="Tor exit IP could not be determined (is tor service started?)",
            data={"tor_active": active, "transparent_proxy": trans_active},
            logs=logs,
        )
    return StepResult(
        status="ok",
        summary=f"Tor {'active' if active else 'inactive'} ({mode}), exit IP {ip}"
                f"{' (confirmed)' if is_tor else ''}",
        data={
            "tor_active": active,
            "transparent_proxy": trans_active,
            "tor_ip": ip,
            "tor_confirmed": bool(is_tor),
        },
        logs=logs,
    )


# ---------------------------------------------------------------------------
# Onion reconnaissance, OPSEC audit, VA & IOC collection
# ---------------------------------------------------------------------------

@step("onion.reachability")
def onion_reachability(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Probe an .onion service over Tor SOCKS5h and archive page/headers."""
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
                          summary="Onion unreachable (connection error). Is Tor running?",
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
        "onion_final_url": r.url,
        "onion_reachable": r.status_code < 500,
        "onion_status_code": r.status_code,
        "onion_response_time": elapsed,
        "onion_title": title,
        "onion_headers": headers,
        "onion_html": r.text,
        "onion_server": headers.get("Server"),
    }
    logs += [
        f"status {r.status_code} in {elapsed}s",
        f"final URL: {r.url}",
        f"title: {title or 'n/a'}",
        f"server: {headers.get('Server', 'n/a')}",
    ]
    return StepResult(
        status="ok" if r.status_code == 200 else "warn",
        summary=f"{url} -> HTTP {r.status_code}{f' ({title})' if title else ''} in {elapsed}s",
        data=data,
        artifacts=[html_path, hdr_path],
        logs=logs,
    )


_REQUIRED_SEC_HEADERS = [
    ("content-security-policy", "medium", "Missing Content-Security-Policy (CSP)"),
    ("x-content-type-options", "low", "Missing X-Content-Type-Options: nosniff"),
    ("x-frame-options", "low", "Missing X-Frame-Options clickjacking protection"),
    ("referrer-policy", "low", "Missing Referrer-Policy (risk of .onion URL leak in Referer)"),
]


@step("onion.opsec_audit")
def onion_opsec_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Audit hidden-service security headers, clearnet resource leaks, cookies,
    metadata endpoints, and favicon hash over Tor SOCKS5h.
    """
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="error", summary="No onion URL provided.")

    html = ctx.context.get("onion_html")
    headers = ctx.context.get("onion_headers")
    s = _socks_session(ctx)
    if html is None or headers is None:
        try:
            r = s.get(url, timeout=30, allow_redirects=True)
            html, headers = r.text, dict(r.headers)
        except Exception as e:
            return StepResult(status="warn", summary=f"Could not fetch target: {e}")

    lower_hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    findings: List[Dict[str, Any]] = []
    logs: List[str] = []

    # 1) Missing security headers
    for hdr, sev, msg in _REQUIRED_SEC_HEADERS:
        if hdr not in lower_hdrs:
            findings.append({"category": "headers", "severity": sev, "title": msg, "detail": hdr})

    # 2) Server / technology banner & ETag disclosure
    for disc in ("server", "x-powered-by", "x-aspnet-version", "etag"):
        if disc in lower_hdrs:
            findings.append({
                "category": "disclosure",
                "severity": "info",
                "title": f"Response discloses {disc}",
                "detail": str(lower_hdrs[disc])[:120],
            })

    # 3) Permissive CORS
    acao = lower_hdrs.get("access-control-allow-origin", "")
    if acao == "*":
        findings.append({
            "category": "cors",
            "severity": "medium",
            "title": "Wildcard CORS (Access-Control-Allow-Origin: *)",
            "detail": acao,
        })

    # 4) Clearnet external resource references (de-anonymization risk for visitors)
    clearnet_refs = set()
    for match in re.findall(r'(?:src|href|action)=["\'](https?://[^"\']+)["\']', html or "", re.IGNORECASE):
        host = urlparse(match).hostname or ""
        if host and not host.endswith(".onion"):
            clearnet_refs.add(host.lower())
    if clearnet_refs:
        findings.append({
            "category": "opsec",
            "severity": "high",
            "title": f"Page embeds/links {len(clearnet_refs)} clearnet host(s)",
            "detail": ", ".join(sorted(clearnet_refs)[:15]),
        })
        logs.append(f"clearnet refs: {', '.join(sorted(clearnet_refs)[:10])}")

    # 5) Common read-only metadata / misconfiguration paths
    exposed_paths = []
    for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.git/HEAD", "/.env"):
        try:
            pr = s.get(url.rstrip("/") + path, timeout=15, allow_redirects=False)
            if pr.status_code == 200 and len(pr.text.strip()) > 0:
                if path == "/.git/HEAD" and "ref:" not in pr.text:
                    continue
                if path == "/.env" and "=" not in pr.text:
                    continue
                exposed_paths.append(path)
                sev = "high" if path in ("/.git/HEAD", "/.env") else "info"
                findings.append({
                    "category": "exposure",
                    "severity": sev,
                    "title": f"Accessible endpoint: {path}",
                    "detail": f"HTTP 200 ({len(pr.text)} bytes)",
                })
                _write_evidence(ctx, f"meta_{path.strip('/').replace('/', '_')}.txt", pr.text[:10000])
        except Exception:
            continue

    # 6) Favicon fingerprint (for clearnet correlation audits)
    favicon_sha256 = None
    try:
        fr = s.get(urljoin(url, "/favicon.ico"), timeout=15)
        if fr.status_code == 200 and fr.content:
            favicon_sha256 = hashlib.sha256(fr.content).hexdigest()
            _write_evidence(ctx, "favicon.ico", fr.content, binary=True)
            logs.append(f"favicon sha256: {favicon_sha256}")
    except Exception:
        pass

    audit = {
        "onion_url": url,
        "audited_at": datetime.now().isoformat(),
        "findings": findings,
        "clearnet_resource_hosts": sorted(clearnet_refs),
        "exposed_metadata_paths": exposed_paths,
        "favicon_sha256": favicon_sha256,
    }
    path = _write_evidence(ctx, "opsec_audit.json", audit)
    high_cnt = sum(1 for f in findings if f["severity"] in ("high", "critical"))
    logs.append(f"total findings: {len(findings)} (high/critical: {high_cnt})")

    return StepResult(
        status="warn" if high_cnt else "ok",
        summary=f"OPSEC audit: {len(findings)} finding(s) ({high_cnt} high, {len(clearnet_refs)} clearnet ref(s))",
        data={
            "opsec_findings": findings,
            "clearnet_resource_hosts": sorted(clearnet_refs),
            "favicon_sha256": favicon_sha256,
        },
        artifacts=[path],
        logs=logs,
    )


_LEAKY_HEADERS = [
    "location", "content-location", "x-forwarded-for", "x-real-ip",
    "x-forwarded-host", "x-backend-server", "x-served-by", "via",
    "x-powered-by", "server", "x-aspnet-version", "x-cache",
]


@step("onion.leak_scan")
def onion_leak_scan(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Detect a clearnet IP leaked by a misconfigured hidden service."""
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

    candidates: Dict[str, List[str]] = {}
    host_candidates: set = set()

    def _add(ip: str, source: str):
        if _is_public_ip(ip):
            candidates.setdefault(ip, [])
            if source not in candidates[ip]:
                candidates[ip].append(source)

    for k, v in (headers or {}).items():
        if k.lower() in _LEAKY_HEADERS:
            for ip in _IPV4_RE.findall(str(v)):
                _add(ip, f"header:{k}")
            logs.append(f"header {k}: {str(v)[:120]}")

    for ip in _IPV4_RE.findall(html or ""):
        _add(ip, "body")
    for host in _HOST_RE.findall(html or ""):
        if not host.endswith(".onion") and "." in host:
            host_candidates.add(host.lower())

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
            status="ok",
            summary="No clearnet IP leak detected. Service appears properly isolated.",
            data={"leaked_ip": None, "leaked_ip_candidates": [],
                  "leaked_hosts": sorted(host_candidates)},
            artifacts=[report_path],
            logs=logs + ["no globally-routable IP found in headers, body, or probes"],
        )

    ips = list(candidates)
    primary = ips[0]
    return StepResult(
        status="warn",
        summary=f"Possible clearnet IP leak: {primary} "
                f"({len(ips)} candidate IP(s))",
        data={"leaked_ip": primary,
              "leaked_ip_candidates": [{"ip": ip, "sources": candidates[ip]} for ip in ips],
              "leaked_hosts": sorted(host_candidates)},
        artifacts=[report_path],
        logs=logs + [f"candidate {ip} via {', '.join(candidates[ip])}" for ip in ips],
    )


@step("onion.crawl_iocs")
def onion_crawl_iocs(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Extract forensic IOCs (v3 .onion links, emails, BTC/XMR, hashes) from target."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    html = ctx.context.get("onion_html") or ""
    if not html and url:
        try:
            html = _socks_session(ctx).get(url, timeout=30).text
        except Exception as e:
            return StepResult(status="warn", summary=f"Could not fetch page for IOC extraction: {e}")

    try:
        from osint.darkweb_osint import ContentAnalyzer
        iocs = ContentAnalyzer.extract_indicators(html)
    except Exception as e:
        return StepResult(status="warn", summary=f"IOC analyzer unavailable: {e}")

    # Filter onion_urls to valid v3 addresses (56 chars)
    iocs["onion_urls"] = sorted({
        u.lower() for u in iocs.get("onion_urls", [])
        if re.fullmatch(r"[a-z2-7]{56}\.onion", u.lower())
    })
    path = _write_evidence(ctx, "iocs.json", iocs)
    total = sum(len(v) for v in iocs.values())
    logs = [f"{k}: {len(v)}" for k, v in iocs.items() if v]
    return StepResult(
        status="ok",
        summary=f"Extracted {total} IOC(s) across {len(logs)} categories",
        data={"extracted_iocs": iocs},
        artifacts=[path],
        logs=logs or ["no IOCs matched"],
    )


@step("onion.nuclei")
def onion_nuclei(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Run Nuclei VA templates against an .onion target over Tor SOCKS5h."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="error", summary="No onion URL provided.")
    if shutil.which("nuclei") is None:
        return StepResult(status="warn", summary="nuclei not installed; skipping.")

    out_path = ctx.evidence_dir / "nuclei_onion.jsonl"
    tags = str(params.get("tags", "cve,misconfig,exposure,headers,ssl"))
    severity = str(params.get("severity", "low,medium,high,critical"))
    rate = str(int(params.get("rate_limit", 15)))
    timeout = int(params.get("timeout", 300))

    cmd = [
        "nuclei", "-u", url,
        "-proxy", f"socks5://127.0.0.1:{_socks_port(ctx)}",
        "-tags", tags,
        "-severity", severity,
        "-rate-limit", rate,
        "-c", "5",
        "-timeout", "20",
        "-retries", "1",
        "-silent", "-jsonl", "-o", str(out_path),
    ]
    logs = [f"$ {' '.join(cmd)}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        logs.append(f"nuclei timed out after {timeout}s (partial results preserved)")
        proc = None

    findings = []
    if out_path.exists():
        for line in out_path.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                info = item.get("info", {})
                findings.append({
                    "id": item.get("template-id", ""),
                    "name": info.get("name", item.get("template-id", "")),
                    "severity": (info.get("severity") or "info").lower(),
                    "matched_at": item.get("matched-at", url),
                })
            except json.JSONDecodeError:
                continue

    if proc and proc.returncode != 0 and not findings:
        logs += (proc.stderr or "").splitlines()[-6:]

    return StepResult(
        status="warn" if any(f["severity"] in ("high", "critical") for f in findings) else "ok",
        summary=f"Nuclei over Tor: {len(findings)} finding(s)",
        data={"nuclei_findings": findings},
        artifacts=[str(out_path)] if out_path.exists() else [],
        logs=logs + [f"[{f['severity'].upper()}] {f['id']}: {f['name']}" for f in findings[:15]],
    )


@step("forensics.screenshot")
def forensics_screenshot(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Capture a headless Chromium screenshot of the .onion page via Tor SOCKS5."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="skipped", summary="No URL to screenshot.")

    browser = shutil.which("chromium") or shutil.which("google-chrome")
    if not browser:
        return StepResult(status="skipped", summary="Chromium not installed; skipping screenshot.")

    shot_path = ctx.evidence_dir / "screenshot.png"
    cmd = [
        browser, "--headless", "--disable-gpu", "--no-sandbox",
        f"--proxy-server=socks5://127.0.0.1:{_socks_port(ctx)}",
        "--window-size=1280,800",
        "--virtual-time-budget=15000",
        f"--screenshot={shot_path}",
        url,
    ]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return StepResult(status="warn", summary="Screenshot capture timed out after 60s.")

    if shot_path.exists() and shot_path.stat().st_size > 0:
        return StepResult(
            status="ok",
            summary=f"Captured screenshot ({shot_path.stat().st_size // 1024} KB)",
            data={"screenshot": shot_path.name},
            artifacts=[str(shot_path)],
        )
    return StepResult(status="warn", summary="Screenshot not produced (page may have failed to render).")


# ---------------------------------------------------------------------------
# Direct network steps (authorized targets only, after Tor stop)
# ---------------------------------------------------------------------------

@step("net.ping")
def net_ping(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """ICMP-ping a clearnet target (direct, non-anonymized)."""
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to ping.")
    if _is_transparent_active():
        return StepResult(status="warn",
                          summary="Skipped direct ping: transparent proxy kill switch is active.")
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
    return StepResult(
        status="ok" if reachable else "warn",
        summary=f"{target} {'reachable' if reachable else 'no ICMP reply'}"
                f"{f', avg {rtt} ms' if rtt else ''} (direct)",
        data={"ping_reachable": reachable, "ping_target": str(target)},
        artifacts=[path],
        logs=out.splitlines()[-6:],
    )


@step("net.nmap")
def net_nmap(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Service/version scan of a clearnet target with nmap (direct, authorized only)."""
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to scan.")
    if _is_transparent_active():
        return StepResult(status="warn",
                          summary="Skipped direct nmap: transparent proxy is still active.")
    if shutil.which("nmap") is None:
        return StepResult(status="warn", summary="nmap is not installed; skipping scan.")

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
# Host / Container / IaC VA wrapper steps (integrates /opt/va-playbooks/bin)
# ---------------------------------------------------------------------------

@step("va.container_audit")
def va_container_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    image = (params.get("image") or "").strip()
    if not image:
        return StepResult(status="error", summary="No container image provided.")
    tool = shutil.which("va-container-audit")
    if not tool:
        return StepResult(status="error", summary="va-container-audit not found on PATH.")
    out_dir = ctx.evidence_dir / "container_audit"
    proc = subprocess.run([tool, image, str(out_dir)], capture_output=True, text=True, timeout=600)
    logs = (proc.stdout or "").splitlines()[-15:] + (proc.stderr or "").splitlines()[-5:]
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"Container audit complete for {image}",
        data={"container_image": image},
        logs=logs,
    )


@step("va.iac_audit")
def va_iac_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    repo = (params.get("repo_path") or "").strip()
    if not repo or not Path(repo).exists():
        return StepResult(status="error", summary=f"Repository path not found: {repo}")
    tool = shutil.which("va-iac-audit")
    if not tool:
        return StepResult(status="error", summary="va-iac-audit not found on PATH.")
    out_dir = ctx.evidence_dir / "iac_audit"
    proc = subprocess.run([tool, repo, str(out_dir)], capture_output=True, text=True, timeout=600)
    logs = (proc.stdout or "").splitlines()[-15:] + (proc.stderr or "").splitlines()[-5:]
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"IaC & SAST audit complete for {repo}",
        data={"iac_repo": repo},
        logs=logs,
    )


# ---------------------------------------------------------------------------
# Forensics / evidence packaging / reporting
# ---------------------------------------------------------------------------

@step("forensics.collect")
def forensics_collect(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Hash all evidence into manifest.json, render HTML+MD+JSON reports,
    and package a downloadable forensic evidence_bundle.zip.
    """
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
        "host": socket.gethostname(),
        "started_at": ctx.started,
        "collected_at": datetime.now().isoformat(),
        "total_items": len(manifest_items),
        "items": manifest_items,
    }
    manifest_path = ctx.run_dir / "manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, default=str)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = ctx.run_dir / f"report_{stamp}.html"
    md_path = ctx.run_dir / f"report_{stamp}.md"
    json_path = ctx.run_dir / f"report_{stamp}.json"

    report_payload = {
        "run": ctx.run_dir.name,
        "playbook": ctx.playbook.name,
        "started": ctx.started,
        "ended": datetime.now().isoformat(),
        "context": {k: v for k, v in ctx.context.items() if k != "onion_html"},
        "manifest": manifest,
    }
    json_path.write_text(json.dumps(report_payload, indent=2, default=str), encoding="utf-8")
    md_path.write_text(_render_markdown_report(ctx, manifest), encoding="utf-8")
    html_path.write_text(_render_html_report(ctx, manifest), encoding="utf-8")

    # Package forensic evidence bundle (.zip)
    bundle_path = ctx.run_dir / "evidence_bundle.zip"
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in [manifest_path, html_path, md_path, json_path, ctx.run_dir / "run.log"]:
            if fpath.exists():
                zf.write(fpath, arcname=fpath.name)
        for p in sorted(ctx.evidence_dir.glob("**/*")):
            if p.is_file():
                zf.write(p, arcname=str(Path("evidence") / p.relative_to(ctx.evidence_dir)))
    bundle_sha = _sha256(bundle_path)
    (ctx.run_dir / "evidence_bundle.zip.sha256").write_text(f"{bundle_sha}  evidence_bundle.zip\n")

    artifacts = [str(manifest_path), str(html_path), str(md_path), str(json_path), str(bundle_path)]
    return StepResult(
        status="ok",
        summary=f"Hashed {len(manifest_items)} evidence item(s), wrote reports & evidence_bundle.zip",
        data={
            "manifest": str(manifest_path),
            "report_html": str(html_path),
            "report_md": str(md_path),
            "report_json": str(json_path),
            "evidence_bundle": str(bundle_path),
            "evidence_bundle_sha256": bundle_sha,
        },
        artifacts=artifacts,
        logs=[
            f"manifest: {manifest_path}",
            f"report: {html_path}",
            f"bundle: {bundle_path} (sha256: {bundle_sha[:16]}...)",
        ],
    )


def _render_markdown_report(ctx: RunContext, manifest: Dict[str, Any]) -> str:
    c = ctx.context
    lines = [
        f"# Ragnarok Forensic & VA Report — {ctx.playbook.name}",
        f"- **Run ID**: `{ctx.run_dir.name}`",
        f"- **Started**: {ctx.started}",
        f"- **Completed**: {datetime.now().isoformat()}",
        f"- **Target**: `{c.get('onion_url') or c.get('container_image') or c.get('iac_repo') or 'N/A'}`",
        f"- **Tor Exit IP**: `{c.get('tor_ip', 'N/A')}`",
        "",
    ]
    if c.get("opsec_findings"):
        lines += ["## OPSEC & Security Header Findings", "| Severity | Category | Finding | Detail |", "| :--- | :--- | :--- | :--- |"]
        for f in c["opsec_findings"]:
            lines.append(f"| {f['severity'].upper()} | {f['category']} | {f['title']} | `{f['detail']}` |")
        lines.append("")
    if c.get("leaked_ip_candidates"):
        lines += ["## Clearnet IP Leak Candidates"]
        for cand in c["leaked_ip_candidates"]:
            lines.append(f"- `{cand['ip']}` (via {', '.join(cand['sources'])})")
        lines.append("")
    if c.get("nuclei_findings"):
        lines += ["## Nuclei Vulnerability Findings", "| Severity | Template | Name | Matched |", "| :--- | :--- | :--- | :--- |"]
        for nf in c["nuclei_findings"]:
            lines.append(f"| {nf['severity'].upper()} | `{nf['id']}` | {nf['name']} | `{nf['matched_at']}` |")
        lines.append("")
    if c.get("open_ports"):
        lines += ["## Open Ports (Nmap)", "| Port | Proto | Service | Product |", "| :--- | :--- | :--- | :--- |"]
        for p in c["open_ports"]:
            lines.append(f"| {p['port']} | {p['protocol']} | {p.get('service') or ''} | {p.get('product') or ''} {p.get('version') or ''} |")
        lines.append("")
    lines += ["## Evidence Manifest (SHA-256)", "| File | Size | SHA-256 |", "| :--- | ---: | :--- |"]
    for item in manifest["items"]:
        lines.append(f"| `{item['filename']}` | {item['size']} | `{item['sha256']}` |")
    return "\n".join(lines) + "\n"


def _render_html_report(ctx: RunContext, manifest: Dict[str, Any]) -> str:
    import html as html_mod
    esc = lambda v: html_mod.escape(str(v)) if v is not None else "N/A"
    c = ctx.context
    sections = []

    sections.append(f"""
    <div class="card">
      <h2>Run Metadata</h2>
      <p><strong>Playbook:</strong> {esc(ctx.playbook.name)}</p>
      <p><strong>Run ID:</strong> <code>{esc(ctx.run_dir.name)}</code></p>
      <p><strong>Target:</strong> <code>{esc(c.get('onion_url') or c.get('container_image') or c.get('iac_repo') or 'N/A')}</code></p>
      <p><strong>HTTP Status:</strong> {esc(c.get('onion_status_code'))} | <strong>Title:</strong> {esc(c.get('onion_title'))}</p>
      <p><strong>Tor Exit IP:</strong> <code>{esc(c.get('tor_ip'))}</code></p>
    </div>""")

    if c.get("screenshot"):
        sections.append(f"""
        <div class="card">
          <h2>Captured Screenshot</h2>
          <img src="/runs/{esc(ctx.run_dir.name)}/file/evidence/{esc(c['screenshot'])}" style="max-width:100%;border-radius:6px;border:1px solid #30363d;">
        </div>""")

    if c.get("opsec_findings"):
        rows = "".join(
            f"<tr><td><span class='sev-{esc(f['severity'])}'>{esc(f['severity'].upper())}</span></td>"
            f"<td>{esc(f['category'])}</td><td>{esc(f['title'])}</td><td><code>{esc(f['detail'])}</code></td></tr>"
            for f in c["opsec_findings"]
        )
        sections.append(f"""
        <div class="card"><h2>OPSEC &amp; Header Audit ({len(c['opsec_findings'])})</h2>
        <table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr>{rows}</table></div>""")

    if c.get("nuclei_findings"):
        rows = "".join(
            f"<tr><td><span class='sev-{esc(f['severity'])}'>{esc(f['severity'].upper())}</span></td>"
            f"<td><code>{esc(f['id'])}</code></td><td>{esc(f['name'])}</td><td><code>{esc(f['matched_at'])}</code></td></tr>"
            for f in c["nuclei_findings"]
        )
        sections.append(f"""
        <div class="card"><h2>Nuclei VA Findings ({len(c['nuclei_findings'])})</h2>
        <table><tr><th>Severity</th><th>Template</th><th>Name</th><th>Matched</th></tr>{rows}</table></div>""")

    if c.get("leaked_ip_candidates"):
        items = "".join(f"<li><code>{esc(x['ip'])}</code> ({esc(', '.join(x['sources']))})</li>" for x in c["leaked_ip_candidates"])
        sections.append(f"<div class='card'><h2>Clearnet IP Leak Candidates</h2><ul>{items}</ul></div>")

    if c.get("open_ports"):
        rows = "".join(
            f"<tr><td>{esc(p['port'])}/{esc(p['protocol'])}</td><td>{esc(p.get('service'))}</td>"
            f"<td>{esc(p.get('product'))} {esc(p.get('version') or '')}</td></tr>"
            for p in c["open_ports"]
        )
        sections.append(f"""
        <div class="card"><h2>Open Ports (Nmap)</h2>
        <table><tr><th>Port</th><th>Service</th><th>Product/Version</th></tr>{rows}</table></div>""")

    ev_rows = "".join(
        f"<tr><td><code>{esc(i['filename'])}</code></td><td>{esc(i['size'])}</td><td><code>{esc(i['sha256'])}</code></td></tr>"
        for i in manifest["items"]
    )
    sections.append(f"""
    <div class="card"><h2>Forensic Evidence Manifest ({len(manifest['items'])} items)</h2>
    <table><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr>{ev_rows}</table></div>""")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Ragnarok Report - {esc(ctx.run_dir.name)}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem;line-height:1.5;}}
.wrap{{max-width:1100px;margin:0 auto;}}
h1,h2{{color:#58a6ff;margin-bottom:.6rem;}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.2rem;margin:1rem 0;}}
table{{width:100%;border-collapse:collapse;font-size:.9rem;}}
th,td{{text-align:left;padding:.5rem;border-bottom:1px solid #30363d;word-break:break-word;}}
th{{color:#58a6ff;}}
code{{background:#1c232c;padding:.15rem .4rem;border-radius:4px;font-size:.85rem;}}
.sev-critical,.sev-high{{color:#f85149;font-weight:700;}}
.sev-medium{{color:#d29922;font-weight:700;}}
.sev-low,.sev-info{{color:#3fb950;}}
</style></head><body><div class="wrap">
<h1>&#9889; Ragnarok Forensic &amp; VA Report</h1>
{''.join(sections)}
</div></body></html>"""


# ---------------------------------------------------------------------------
# Debug / test steps
# ---------------------------------------------------------------------------

@step("debug.set_context")
def debug_set_context(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return StepResult(status="ok", summary=f"Set {len(params)} context key(s): {', '.join(params)}",
                      data=dict(params))


@step("debug.echo")
def debug_echo(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return StepResult(status="ok", summary=str(params.get("message", "")))
