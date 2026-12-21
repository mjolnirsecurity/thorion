#!/usr/bin/env python3
"""
Ragnarok step handlers.

Each handler takes (RunContext, params) and returns a StepResult. Handlers are
registered with the @step("name") decorator and referenced from playbooks via
their `uses:` field.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests

from . import audit as audit_mod
from . import forensics as fr
from . import intel as intel_mod
from . import probing as pb_mod
from . import reporting as rpt_mod
from .engine import RAGNAROK_HOME, RUNS_DIR, RunContext, StepResult, step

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
    if not THORION_CLI.exists():
        return StepResult(status="error", summary=f"Thorion CLI not found at {THORION_CLI}")
    args = ["--start"]
    if params.get("country"):
        args += ["--country", str(params["country"])]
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
    proc = subprocess.run(_thorion_cmd("--stop"), capture_output=True, text=True, timeout=120)
    status = "ok" if proc.returncode == 0 else "error"
    return StepResult(
        status=status,
        summary="Transparent proxy stopped, direct network restored" if status == "ok" else "Failed to stop proxy",
        data={"tor_active": False, "transparent_proxy": False},
        logs=(proc.stdout or proc.stderr or "").splitlines()[-8:],
    )


@step("tor.new_identity")
def tor_new_identity(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    proc = subprocess.run(_thorion_cmd("--new-identity"), capture_output=True, text=True, timeout=60)
    time.sleep(2)
    ip, _ = _tor_public_ip(ctx)
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"New circuit requested{f'; exit IP now {ip}' if ip else ''}",
        data={"tor_ip": ip} if ip else {},
    )


@step("tor.status")
def tor_status(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    try:
        active = subprocess.run(["systemctl", "is-active", "tor"],
                                capture_output=True, text=True).stdout.strip() == "active"
    except Exception:
        active = False
    bootstrap = pb_mod.check_tor_bootstrap(int(ctx.config.get("tor_control_port", 9051)))
    trans_active = _is_transparent_active()
    if trans_active:
        ip, is_tor = _transparent_public_ip()
        mode = "transparent"
    else:
        ip, is_tor = _tor_public_ip(ctx)
        mode = "socks5h"
    logs = [
        f"tor service active: {active}",
        f"bootstrap progress: {f'{bootstrap}%' if bootstrap is not None else 'n/a'}",
        f"transparent proxy active: {trans_active}",
        f"exit IP ({mode}): {ip or 'unknown'}",
        f"confirmed Tor: {is_tor}",
    ]
    if not ip:
        return StepResult(status="warn", summary="Tor exit IP could not be determined (is tor service started?)",
                          data={"tor_active": active, "transparent_proxy": trans_active}, logs=logs)
    return StepResult(
        status="ok",
        summary=f"Tor {'active' if active else 'inactive'} ({mode}), exit IP {ip}{' (confirmed)' if is_tor else ''}",
        data={"tor_active": active, "transparent_proxy": trans_active, "tor_ip": ip, "tor_confirmed": bool(is_tor)},
        logs=logs,
    )


# ---------------------------------------------------------------------------
# Onion reachability (with retry/backoff), port probe, fingerprinting & OPSEC
# ---------------------------------------------------------------------------

@step("onion.reachability")
def onion_reachability(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Probe an .onion service over Tor SOCKS5h with retry/backoff for HSDir warm-up."""
    raw_url = (params.get("url") or ctx.context.get("onion_url", "")).strip()
    url = _normalize_url(raw_url)
    if not url:
        return StepResult(status="error", summary="No onion URL provided.")

    timeout = int(params.get("timeout", 35))
    retries = int(params.get("retries", 3))
    s = _socks_session(ctx)
    logs: List[str] = []

    resp = None
    last_err = None
    elapsed = 0.0
    tried_urls = [url]
    if not raw_url.startswith(("http://", "https://")) and url.startswith("http://"):
        tried_urls.append("https://" + url[len("http://"):])

    for attempt in range(1, retries + 1):
        target_u = tried_urls[min(attempt - 1, len(tried_urls) - 1)] if attempt == 2 and len(tried_urls) > 1 else url
        t0 = time.time()
        logs.append(f"attempt {attempt}/{retries}: GET {target_u}")
        try:
            resp = s.get(target_u, timeout=timeout, allow_redirects=True)
            elapsed = round(time.time() - t0, 2)
            url = target_u
            break
        except Exception as e:
            last_err = str(e)[:200]
            logs.append(f"  failed ({round(time.time() - t0, 2)}s): {last_err}")
            # Fail fast on 0x01 (malformed v3 address)
            if "0x01:" in last_err:
                break
            if attempt < retries:
                time.sleep(2.5)

    if resp is None:
        return StepResult(
            status="warn",
            summary=f"Onion unreachable after {attempt} attempt(s)",
            data={"onion_url": url, "onion_reachable": False},
            logs=logs,
        )

    title = None
    m = re.search(r"<title[^>]*>([^<]+)</title>", resp.text, re.IGNORECASE)
    if m:
        title = m.group(1).strip()[:200]

    headers = dict(resp.headers)
    html_path = _write_evidence(ctx, "onion_page.html", resp.content, binary=True)
    hdr_path = _write_evidence(ctx, "onion_headers.json", headers)

    data = {
        "onion_url": url,
        "onion_final_url": resp.url,
        "onion_reachable": resp.status_code < 500,
        "onion_status_code": resp.status_code,
        "onion_response_time": elapsed,
        "onion_title": title,
        "onion_headers": headers,
        "onion_html": resp.text,
        "onion_server": headers.get("Server"),
        "onion_content_sha256": hashlib.sha256(resp.content).hexdigest(),
    }
    logs += [f"status {resp.status_code} in {elapsed}s ({len(resp.content)} bytes)", f"title: {title or 'n/a'}"]
    return StepResult(
        status="ok" if resp.status_code == 200 else "warn",
        summary=f"{url} -> HTTP {resp.status_code}{f' ({title})' if title else ''} in {elapsed}s",
        data=data,
        artifacts=[html_path, hdr_path],
        logs=logs,
    )


@step("onion.port_probe")
def onion_port_probe(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Probe common TCP ports on the .onion hidden service over Tor SOCKS5."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    host = urlparse(url).hostname
    if not host:
        return StepResult(status="error", summary="No valid .onion hostname.")

    ports = params.get("ports") or pb_mod.DEFAULT_ONION_PORTS
    if isinstance(ports, str):
        ports = [int(p.strip()) for p in ports.split(",") if p.strip().isdigit()]

    results = pb_mod.probe_onion_ports(host, ports=ports, socks_port=_socks_port(ctx))
    open_ports = [r for r in results if r["open"]]
    path = _write_evidence(ctx, "onion_ports.json", {"host": host, "results": results})
    logs = [
        f"port {r['port']}: OPEN ({r.get('connect_ms')}ms) {r.get('banner') or ''}".strip()
        for r in open_ports
    ]
    return StepResult(
        status="ok",
        summary=f"Hidden service ports open: {[r['port'] for r in open_ports] or 'none'} (of {len(ports)} probed)",
        data={"onion_open_ports": open_ports},
        artifacts=[path],
        logs=logs or ["no open ports detected"],
    )


@step("onion.fingerprint")
def onion_fingerprint(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Extract favicon mmh3/SHA-256, TLS cert SANs/fp, clock skew, 404 hash & tech stack."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    host = urlparse(url).hostname
    if not host:
        return StepResult(status="error", summary="No valid .onion URL.")

    s = _socks_session(ctx)
    headers = ctx.context.get("onion_headers") or {}
    html = ctx.context.get("onion_html") or ""
    stack_info = pb_mod.detect_stack_and_skew(headers, html)

    # Favicon mmh3 + SHA-256
    favicon_mmh3 = None
    favicon_sha256 = None
    try:
        fr_resp = s.get(urljoin(url, "/favicon.ico"), timeout=15)
        if fr_resp.status_code == 200 and fr_resp.content:
            favicon_mmh3 = pb_mod.shodan_favicon_hash(fr_resp.content)
            favicon_sha256 = hashlib.sha256(fr_resp.content).hexdigest()
            _write_evidence(ctx, "favicon.ico", fr_resp.content, binary=True)
    except Exception:
        pass

    # 404 error-page fingerprint
    err404_sha256 = None
    try:
        r404 = s.get(url.rstrip("/") + "/ragnarok-nonexistent-404-probe", timeout=15)
        if r404.content:
            err404_sha256 = hashlib.sha256(r404.content).hexdigest()
    except Exception:
        pass

    # TLS certificate inspection (if HTTPS or port 443 open)
    tls_info = None
    open_port_nums = {p["port"] for p in (ctx.context.get("onion_open_ports") or [])}
    if url.startswith("https://") or 443 in open_port_nums:
        tls_info = pb_mod.inspect_onion_tls(host, port=443, socks_port=_socks_port(ctx))

    fp = {
        "onion_url": url,
        "favicon_mmh3": favicon_mmh3,
        "favicon_sha256": favicon_sha256,
        "error_404_sha256": err404_sha256,
        "tls": tls_info,
        **stack_info,
    }
    path = _write_evidence(ctx, "fingerprint.json", fp)
    logs = [
        f"stack: {', '.join(stack_info['technologies']) or 'unknown'}",
        f"favicon mmh3 (Shodan): {favicon_mmh3}",
        f"clock skew: {stack_info['clock_skew_seconds']}s",
        f"scripts: {len(stack_info['scripts'])}, api paths: {len(stack_info['api_paths'])}",
    ]
    if tls_info:
        logs.append(f"TLS {tls_info.get('protocol')} sha256={tls_info.get('sha256', '')[:16]}... clearnet SANs={tls_info.get('clearnet_sans')}")

    return StepResult(
        status="warn" if (tls_info and tls_info.get("clearnet_sans")) else "ok",
        summary=f"Fingerprint: {len(stack_info['technologies'])} tech clue(s), favicon mmh3={favicon_mmh3}, skew={stack_info['clock_skew_seconds']}s",
        data={
            "fingerprint": fp,
            "favicon_mmh3": favicon_mmh3,
            "favicon_sha256": favicon_sha256,
            "tls_info": tls_info,
        },
        artifacts=[path],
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

    for hdr, sev, msg in _REQUIRED_SEC_HEADERS:
        if hdr not in lower_hdrs:
            findings.append({"category": "headers", "severity": sev, "title": msg, "detail": hdr})
    for disc in ("server", "x-powered-by", "x-aspnet-version", "etag"):
        if disc in lower_hdrs:
            findings.append({"category": "disclosure", "severity": "info",
                             "title": f"Response discloses {disc}", "detail": str(lower_hdrs[disc])[:120]})
    if lower_hdrs.get("access-control-allow-origin") == "*":
        findings.append({"category": "cors", "severity": "medium",
                         "title": "Wildcard CORS (Access-Control-Allow-Origin: *)", "detail": "*"})

    # Separate active clearnet embeds (auto-loaded on page render -> high OPSEC risk)
    # from passive outbound <a href> links (intel/context -> info only).
    active_clearnet_embeds = set()
    for match in re.findall(
        r'<(?:script|img|iframe|video|audio|source|embed)[^>]+src=["\'](https?://[^"\']+)["\']',
        html or "", re.IGNORECASE,
    ):
        h = urlparse(match).hostname or ""
        if h and not h.endswith(".onion"):
            active_clearnet_embeds.add(h.lower())
    for match in re.findall(
        r'<link[^>]+href=["\'](https?://[^"\']+)["\']',
        html or "", re.IGNORECASE,
    ):
        h = urlparse(match).hostname or ""
        if h and not h.endswith(".onion"):
            active_clearnet_embeds.add(h.lower())

    outbound_clearnet_links = set()
    for match in re.findall(r'<a[^>]+href=["\'](https?://[^"\']+)["\']', html or "", re.IGNORECASE):
        h = urlparse(match).hostname or ""
        if h and not h.endswith(".onion") and h.lower() not in active_clearnet_embeds:
            outbound_clearnet_links.add(h.lower())

    if active_clearnet_embeds:
        findings.append({"category": "opsec", "severity": "high",
                         "title": f"Page actively embeds {len(active_clearnet_embeds)} clearnet resource host(s)",
                         "detail": ", ".join(sorted(active_clearnet_embeds)[:15])})
        logs.append(f"active clearnet embeds: {', '.join(sorted(active_clearnet_embeds)[:10])}")
    if outbound_clearnet_links:
        findings.append({"category": "intel", "severity": "info",
                         "title": f"Page links to {len(outbound_clearnet_links)} outbound clearnet host(s)",
                         "detail": ", ".join(sorted(outbound_clearnet_links)[:15])})
        logs.append(f"outbound clearnet links: {len(outbound_clearnet_links)} host(s)")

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
                findings.append({"category": "exposure", "severity": sev,
                                 "title": f"Accessible endpoint: {path}", "detail": f"HTTP 200 ({len(pr.text)} bytes)"})
                _write_evidence(ctx, f"meta_{path.strip('/').replace('/', '_')}.txt", pr.text[:10000])
        except Exception:
            continue

    audit = {
        "onion_url": url,
        "audited_at": datetime.now().isoformat(),
        "findings": findings,
        "active_clearnet_embeds": sorted(active_clearnet_embeds),
        "outbound_clearnet_links": sorted(outbound_clearnet_links),
        "exposed_metadata_paths": exposed_paths,
    }
    path = _write_evidence(ctx, "opsec_audit.json", audit)
    high_cnt = sum(1 for f in findings if f["severity"] in ("high", "critical"))
    return StepResult(
        status="warn" if high_cnt else "ok",
        summary=f"OPSEC audit: {len(findings)} finding(s) ({high_cnt} high, {len(active_clearnet_embeds)} active embed(s), {len(outbound_clearnet_links)} outbound link(s))",
        data={
            "opsec_findings": findings,
            "active_clearnet_embeds": sorted(active_clearnet_embeds),
            "outbound_clearnet_links": sorted(outbound_clearnet_links),
        },
        artifacts=[path],
        logs=logs + [f"total findings: {len(findings)} (high/critical: {high_cnt})"],
    )


_LEAKY_HEADERS = [
    "location", "content-location", "x-forwarded-for", "x-real-ip",
    "x-forwarded-host", "x-backend-server", "x-served-by", "via",
    "x-powered-by", "server", "x-aspnet-version", "x-cache",
]


@step("onion.leak_scan")
def onion_leak_scan(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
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
            return StepResult(status="warn", summary="Could not fetch onion for leak analysis.", logs=[str(e)[:200]])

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
                    logs.append(f"{probe} -> {len(found)} IP(s)")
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
            data={"leaked_ip": None, "leaked_ip_candidates": [], "leaked_hosts": sorted(host_candidates)},
            artifacts=[report_path],
            logs=logs + ["no globally-routable IP found"],
        )
    ips = list(candidates)
    return StepResult(
        status="warn",
        summary=f"Possible clearnet IP leak: {ips[0]} ({len(ips)} candidate IP(s))",
        data={"leaked_ip": ips[0],
              "leaked_ip_candidates": [{"ip": ip, "sources": candidates[ip]} for ip in ips],
              "leaked_hosts": sorted(host_candidates)},
        artifacts=[report_path],
        logs=logs + [f"candidate {ip} via {', '.join(candidates[ip])}" for ip in ips],
    )


@step("onion.crawl_iocs")
def onion_crawl_iocs(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Extract rich IOCs (v3 .onion, BTC/Bech32/XMR/ETH, PGP keys, handles, emails)."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    html = ctx.context.get("onion_html") or ""
    if not html and url:
        try:
            html = _socks_session(ctx).get(url, timeout=30).text
        except Exception as e:
            return StepResult(status="warn", summary=f"Could not fetch page for IOC extraction: {e}")

    iocs = pb_mod.extract_rich_iocs(html)
    path = _write_evidence(ctx, "iocs.json", iocs)
    non_empty = {k: len(v) for k, v in iocs.items() if v and k != "defanged_onions"}
    total = sum(non_empty.values())
    return StepResult(
        status="ok",
        summary=f"Extracted {total} IOC(s) ({', '.join(f'{k}={v}' for k, v in non_empty.items()) or 'none'})",
        data={"extracted_iocs": iocs},
        artifacts=[path],
        logs=[f"{k}: {v}" for k, v in non_empty.items()] or ["no IOCs matched"],
    )


@step("onion.nuclei")
def onion_nuclei(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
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
        "-tags", tags, "-severity", severity, "-rate-limit", rate,
        "-c", "5", "-timeout", "20", "-retries", "1", "-silent", "-jsonl", "-o", str(out_path),
    ]
    logs = [f"$ {' '.join(cmd)}"]
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        logs.append(f"nuclei timed out after {timeout}s (partial results preserved)")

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

    return StepResult(
        status="warn" if any(f["severity"] in ("high", "critical") for f in findings) else "ok",
        summary=f"Nuclei over Tor: {len(findings)} finding(s)",
        data={"nuclei_findings": findings},
        artifacts=[str(out_path)] if out_path.exists() else [],
        logs=logs + [f"[{f['severity'].upper()}] {f['id']}: {f['name']}" for f in findings[:15]],
    )


# ---------------------------------------------------------------------------
# Forensic archival, browser capture, EXIF audit, diff, STIX & sealing
# ---------------------------------------------------------------------------

@step("forensics.warc")
def forensics_warc(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Write ISO 28500 WARC/1.0 gzipped web archive of the captured .onion response."""
    url = ctx.context.get("onion_url")
    page_file = ctx.evidence_dir / "onion_page.html"
    if not url or not page_file.exists():
        return StepResult(status="skipped", summary="No captured HTTP response to archive in WARC.")

    warc_path = ctx.evidence_dir / "archive.warc.gz"
    fr.write_warc_archive(
        out_path=warc_path,
        url=url,
        status_code=int(ctx.context.get("onion_status_code") or 200),
        resp_headers=ctx.context.get("onion_headers") or {},
        body_bytes=page_file.read_bytes(),
    )
    return StepResult(
        status="ok",
        summary=f"Archived ISO 28500 WARC ({warc_path.stat().st_size // 1024} KB)",
        data={"warc_file": warc_path.name},
        artifacts=[str(warc_path)],
    )


@step("forensics.browser_capture")
def forensics_browser_capture(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Capture headless Chromium PNG screenshot, PDF render & post-JS DOM over Tor SOCKS5."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="skipped", summary="No URL to capture.")
    browser = shutil.which("chromium") or shutil.which("google-chrome")
    if not browser:
        return StepResult(status="skipped", summary="Chromium not installed; skipping browser capture.")

    base_flags = [
        browser, "--headless", "--disable-gpu", "--no-sandbox",
        f"--proxy-server=socks5://127.0.0.1:{_socks_port(ctx)}",
        "--window-size=1280,1024",
        "--virtual-time-budget=15000",
    ]
    artifacts: List[str] = []
    data: Dict[str, Any] = {}

    shot = ctx.evidence_dir / "screenshot.png"
    pdf = ctx.evidence_dir / "page.pdf"
    dom = ctx.evidence_dir / "dom_rendered.html"

    try:
        subprocess.run([*base_flags, f"--screenshot={shot}", url], capture_output=True, timeout=60)
        if shot.exists() and shot.stat().st_size > 0:
            artifacts.append(str(shot))
            data["screenshot"] = shot.name
    except Exception:
        pass

    try:
        subprocess.run([*base_flags, f"--print-to-pdf={pdf}", url], capture_output=True, timeout=60)
        if pdf.exists() and pdf.stat().st_size > 0:
            artifacts.append(str(pdf))
            data["page_pdf"] = pdf.name
    except Exception:
        pass

    try:
        proc = subprocess.run([*base_flags, "--dump-dom", url], capture_output=True, text=True, timeout=60)
        if proc.stdout:
            dom.write_text(proc.stdout, encoding="utf-8", errors="replace")
            artifacts.append(str(dom))
            data["dom_rendered"] = dom.name
    except Exception:
        pass

    return StepResult(
        status="ok" if artifacts else "warn",
        summary=f"Browser capture produced {len(artifacts)} artifact(s) (PNG/PDF/DOM)",
        data=data,
        artifacts=artifacts,
    )


# Backwards-compatible alias for earlier playbooks
@step("forensics.screenshot")
def forensics_screenshot(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return forensics_browser_capture(ctx, params)


@step("forensics.exif_audit")
def forensics_exif_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Download linked same-origin images/PDFs over Tor and run exiftool metadata audit."""
    url = ctx.context.get("onion_url")
    html = ctx.context.get("onion_html") or ""
    if not url or not html:
        return StepResult(status="skipped", summary="No HTML content for media metadata audit.")

    res = fr.audit_embedded_media_exif(
        base_url=url,
        html=html,
        session=_socks_session(ctx),
        media_dir=ctx.evidence_dir / "media",
        max_files=int(params.get("max_files", 8)),
    )
    path = _write_evidence(ctx, "exif_audit.json", res)
    with_meta = [r for r in res["records"] if r["interesting_metadata"]]
    return StepResult(
        status="warn" if with_meta else "ok",
        summary=f"EXIF audit: {res['downloaded_count']}/{res['candidates_found']} asset(s) inspected, {len(with_meta)} with metadata",
        data={"exif_audit": res},
        artifacts=[path],
        logs=[f"{r['file']}: {r['interesting_metadata']}" for r in with_meta[:10]] or ["no revealing EXIF metadata found"],
    )


@step("forensics.diff")
def forensics_diff(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Diff current snapshot against the most recent previous run for the same .onion."""
    diff = fr.diff_against_previous_run(RUNS_DIR, ctx.run_dir, ctx.context)
    path = _write_evidence(ctx, "diff_report.json", diff)
    if not diff.get("has_previous"):
        return StepResult(status="ok", summary="Baseline run (no previous snapshot for this target)",
                          data={"snapshot_diff": diff}, artifacts=[path])
    return StepResult(
        status="warn" if diff["change_count"] > 0 else "ok",
        summary=f"Diff vs {diff['previous_run']}: {diff['change_count']} change(s) detected",
        data={"snapshot_diff": diff},
        artifacts=[path],
        logs=[json.dumps(c) for c in diff["changes"][:10]],
    )


@step("forensics.stix_export")
def forensics_stix_export(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Export observed indicators and metadata as a STIX 2.1 JSON bundle."""
    bundle = fr.build_stix2_bundle(ctx.run_dir.name, ctx.context)
    stix_path = ctx.run_dir / "stix2_bundle.json"
    stix_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return StepResult(
        status="ok",
        summary=f"Exported STIX 2.1 bundle ({len(bundle['objects'])} objects)",
        data={"stix2_bundle": str(stix_path)},
        artifacts=[str(stix_path)],
    )


# ---------------------------------------------------------------------------
# Direct network steps (authorized targets only, after Tor stop)
# ---------------------------------------------------------------------------

@step("net.ping")
def net_ping(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to ping.")
    if _is_transparent_active():
        return StepResult(status="warn", summary="Skipped direct ping: transparent proxy kill switch is active.")
    count = str(int(params.get("count", 3)))
    try:
        proc = subprocess.run(["ping", "-c", count, "-W", "2", str(target)],
                              capture_output=True, text=True, timeout=30)
    except Exception as e:
        return StepResult(status="warn", summary=f"Ping failed: {e}")
    out = proc.stdout or ""
    path = _write_evidence(ctx, f"ping_{target}.txt", out)
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"{target} {'reachable' if proc.returncode == 0 else 'no ICMP reply'} (direct)",
        data={"ping_reachable": proc.returncode == 0, "ping_target": str(target)},
        artifacts=[path],
        logs=out.splitlines()[-6:],
    )


@step("net.nmap")
def net_nmap(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    target = params.get("target") or ctx.context.get("leaked_ip")
    if not target:
        return StepResult(status="skipped", summary="No clearnet target to scan.")
    if _is_transparent_active():
        return StepResult(status="warn", summary="Skipped direct nmap: transparent proxy is still active.")
    if shutil.which("nmap") is None:
        return StepResult(status="warn", summary="nmap is not installed; skipping scan.")

    xml_path = ctx.evidence_dir / f"nmap_{target}.xml"
    cmd = ["nmap", "-Pn", "-sV", "--top-ports", str(int(params.get("top_ports", 1000))), "-oX", str(xml_path), str(target)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=int(params.get("timeout", 600)))
    except subprocess.TimeoutExpired:
        return StepResult(status="warn", summary=f"nmap scan of {target} timed out.")

    txt_path = _write_evidence(ctx, f"nmap_{target}.txt", proc.stdout or "")
    open_ports = _parse_nmap_xml(xml_path)
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"nmap {target}: {len(open_ports)} open port(s)",
        data={"nmap_target": str(target), "open_ports": open_ports},
        artifacts=[str(xml_path), txt_path],
        logs=(proc.stdout or "").splitlines()[-15:],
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
# Host / Container / IaC VA wrappers
# ---------------------------------------------------------------------------

@step("va.container_audit")
def va_container_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    image = (params.get("image") or "").strip()
    if not image:
        return StepResult(status="error", summary="No container image provided.")
    tool = shutil.which("va-container-audit")
    if not tool:
        return StepResult(status="error", summary="va-container-audit not found on PATH.")
    proc = subprocess.run([tool, image, str(ctx.evidence_dir / "container_audit")],
                          capture_output=True, text=True, timeout=600)
    return StepResult(status="ok" if proc.returncode == 0 else "warn",
                      summary=f"Container audit complete for {image}",
                      data={"container_image": image},
                      logs=(proc.stdout or "").splitlines()[-15:])


@step("va.iac_audit")
def va_iac_audit(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    repo = (params.get("repo_path") or "").strip()
    if not repo or not Path(repo).exists():
        return StepResult(status="error", summary=f"Repository path not found: {repo}")
    tool = shutil.which("va-iac-audit")
    if not tool:
        return StepResult(status="error", summary="va-iac-audit not found on PATH.")
    proc = subprocess.run([tool, repo, str(ctx.evidence_dir / "iac_audit")],
                          capture_output=True, text=True, timeout=600)
    return StepResult(status="ok" if proc.returncode == 0 else "warn",
                      summary=f"IaC & SAST audit complete for {repo}",
                      data={"iac_repo": repo},
                      logs=(proc.stdout or "").splitlines()[-15:])


# ---------------------------------------------------------------------------
# Phase 1-3: Intel correlation, Deep web audits & Enterprise VA wrappers
# ---------------------------------------------------------------------------

@step("intel.enrich")
def intel_enrich(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Index pivots in SQLite (~/.ragnarok/index.db) for cross-target correlation
    and optionally enrich via Shodan/VirusTotal/OTX when API keys are configured.
    """
    corr = intel_mod.index_and_correlate(RAGNAROK_HOME / "index.db", ctx.run_dir.name, ctx.context)
    ext = intel_mod.enrich_external(ctx.context, ctx.config)
    payload = {"correlation": corr, "external": ext}
    path = _write_evidence(ctx, "intel_enrichment.json", payload)
    matches = corr["cross_target_matches"]
    logs = [f"indexed {corr['pivots_indexed']} pivot(s); cross-target matches: {len(matches)}"]
    for m in matches[:10]:
        logs.append(f"MATCH {m['pivot_type']}={m['pivot_value']} -> {len(m['matched_targets'])} other target(s)")
    return StepResult(
        status="warn" if matches else "ok",
        summary=f"Intel: {corr['pivots_indexed']} pivot(s) indexed, {len(matches)} cross-target match(es)",
        data={"intel_enrichment": payload, "cross_target_matches": matches},
        artifacts=[path],
        logs=logs,
    )


@step("audit.js_analysis")
def audit_js_analysis(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Download same-origin JS bundles and scan for secrets, endpoints, source maps & library versions."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    html = ctx.context.get("onion_html") or ""
    if not url or not html:
        return StepResult(status="skipped", summary="No HTML available for JS bundle analysis.")
    sess = _socks_session(ctx) if ".onion" in url else requests.Session()
    res = audit_mod.analyze_js_bundles(url, html, sess, ctx.evidence_dir / "js")
    path = _write_evidence(ctx, "js_analysis.json", res)
    return StepResult(
        status="warn" if res["findings"] else "ok",
        summary=f"JS analysis: {res['scripts_analyzed']} bundle(s), {len(res['libraries_detected'])} lib(s), {len(res['findings'])} finding(s)",
        data={"js_analysis": res, "js_findings": res["findings"]},
        artifacts=[path],
        logs=[f"libs: {res['libraries_detected']}", f"endpoints: {len(res['endpoints_discovered'])}"],
    )


@step("audit.headers_cookies_deep")
def audit_headers_cookies_deep(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Deep cookie flag matrix and HTTP OPTIONS method exposure audit."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    headers = ctx.context.get("onion_headers") or {}
    if not url:
        return StepResult(status="skipped", summary="No target URL for cookie/method audit.")
    sess = _socks_session(ctx) if ".onion" in url else requests.Session()
    res = audit_mod.audit_headers_cookies_deep(url, headers, sess)
    path = _write_evidence(ctx, "headers_cookies_deep.json", res)
    return StepResult(
        status="warn" if res["findings"] else "ok",
        summary=f"Deep cookie/method audit: {len(res['cookies'])} cookie(s), {len(res['findings'])} finding(s)",
        data={"headers_cookies_deep": res, "headers_cookies_findings": res["findings"]},
        artifacts=[path],
        logs=[f"Allow: {res['allowed_methods']}", f"findings: {len(res['findings'])}"],
    )


@step("audit.surface_map")
def audit_surface_map(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Map endpoints and technologies using katana and whatweb (saving raw logs)."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="skipped", summary="No target URL for surface mapping.")
    res = audit_mod.run_surface_map(url, ctx.evidence_dir / "surface", socks_port=_socks_port(ctx))
    path = _write_evidence(ctx, "surface_map.json", res)
    return StepResult(
        status="ok",
        summary=f"Surface map: {len(res['endpoints'])} endpoint(s) discovered",
        data={"surface_endpoints": res["endpoints"]},
        artifacts=[path],
        logs=res["logs"],
    )


@step("audit.web_baseline")
def audit_web_baseline(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Run Nuclei, Nikto, OWASP ZAP, and testssl automatically and collect all raw logs."""
    url = _normalize_url(params.get("url") or ctx.context.get("onion_url", ""))
    if not url:
        return StepResult(status="error", summary="No target URL provided for web baseline scan.")
    res = audit_mod.run_web_scanners(
        url=url,
        scans_dir=ctx.evidence_dir / "scans",
        socks_port=_socks_port(ctx),
        run_nuclei=str(params.get("run_nuclei", "yes")).lower() not in ("no", "false", "0"),
        run_nikto=str(params.get("run_nikto", "yes")).lower() not in ("no", "false", "0"),
        run_zap=str(params.get("run_zap", "yes")).lower() not in ("no", "false", "0"),
        run_testssl=str(params.get("run_testssl", "yes")).lower() not in ("no", "false", "0"),
        nuclei_tags=str(params.get("nuclei_tags", "cve,misconfig,exposure,headers,ssl")),
        timeout_per_tool=int(params.get("timeout", 240)),
    )
    path = _write_evidence(ctx, "web_baseline_summary.json", res)
    highs = sum(1 for f in res["findings"] if f["severity"] in ("high", "critical"))
    return StepResult(
        status="warn" if highs else "ok",
        summary=f"Web scanners ({', '.join(res['tools_run'])}): {len(res['findings'])} finding(s) ({highs} high/crit)",
        data={"web_scanner_findings": res["findings"], "web_scanners_run": res["tools_run"]},
        artifacts=[path, *res["artifacts"]],
        logs=res["logs"],
    )


@step("va.external_sweep")
def va_external_sweep(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Wrap /usr/local/bin/va-external-sweep for authorized clearnet perimeter assessments."""
    target = (params.get("target") or "").strip()
    if not target:
        return StepResult(status="error", summary="No authorized target/IP/domain provided.")
    tool = shutil.which("va-external-sweep")
    if not tool:
        return StepResult(status="error", summary="va-external-sweep not found on PATH.")
    eng_dir = ctx.evidence_dir / "external_sweep"
    eng_dir.mkdir(parents=True, exist_ok=True)
    (eng_dir / "scope.txt").write_text(target + "\n", encoding="utf-8")
    (eng_dir / "exclude.txt").write_text("", encoding="utf-8")
    proc = subprocess.run([tool, str(eng_dir), "--rate", str(int(params.get("rate", 200)))],
                          capture_output=True, text=True, timeout=900)
    return StepResult(
        status="ok" if proc.returncode == 0 else "warn",
        summary=f"External VA sweep completed for {target}",
        data={"external_target": target},
        logs=(proc.stdout or "").splitlines()[-15:],
    )


@step("va.gvm_import")
def va_gvm_import(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Import an OpenVAS/Greenbone XML report into Ragnarok's unified findings & bundle."""
    xml_raw = (params.get("xml_path") or "").strip()
    if not xml_raw or not Path(xml_raw).is_file():
        return StepResult(status="error", summary=f"GVM XML report not found: {xml_raw}")
    xml_path = Path(xml_raw)
    findings = rpt_mod.parse_gvm_xml(xml_path)
    shutil.copy2(xml_path, ctx.evidence_dir / xml_path.name)
    out = _write_evidence(ctx, "gvm_findings.json", findings)
    return StepResult(
        status="warn" if any(f["severity"] in ("high", "critical") for f in findings) else "ok",
        summary=f"Imported {len(findings)} Greenbone/OpenVAS finding(s)",
        data={"gvm_findings": findings},
        artifacts=[out],
    )


@step("va.cloud_posture")
def va_cloud_posture(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Run Prowler read-only cloud security posture assessment."""
    provider = (params.get("provider") or "aws").strip().lower()
    profile = (params.get("profile") or "").strip()
    tool = shutil.which("prowler")
    if not tool:
        return StepResult(status="error", summary="prowler not found on PATH.")
    out_dir = ctx.evidence_dir / "cloud_prowler"
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [tool, provider, "-M", "json-asff", "csv", "html", "-o", str(out_dir)]
    if profile and provider == "aws":
        cmd += ["-p", profile]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    return StepResult(
        status="ok" if proc.returncode in (0, 3) else "warn",
        summary=f"Prowler {provider} posture audit finished (exit {proc.returncode})",
        data={"cloud_provider": provider},
        logs=(proc.stdout or "").splitlines()[-12:],
    )


# ---------------------------------------------------------------------------
# Forensic manifest, reports, RFC 3161 seal & evidence bundle
# ---------------------------------------------------------------------------

@step("forensics.collect")
def forensics_collect(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    """Hash all evidence, export STIX 2.1, render HTML/MD/JSON reports,
    RFC 3161 timestamp manifest, and package evidence_bundle.zip.
    """
    # Ensure STIX 2.1 bundle exists
    stix_path = ctx.run_dir / "stix2_bundle.json"
    if not stix_path.exists():
        stix_path.write_text(json.dumps(fr.build_stix2_bundle(ctx.run_dir.name, ctx.context), indent=2), encoding="utf-8")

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
    manifest_path.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")

    # RFC 3161 trusted timestamping & optional GPG signing
    ts_res = {"ok": False}
    if params.get("rfc3161", True) and not _is_transparent_active():
        ts_res = fr.rfc3161_timestamp(manifest_path)
    gpg_sig = fr.gpg_detach_sign(manifest_path, params.get("gpg_key"))

    # Unified findings, risk/posture score, CSV & Executive PDF
    unified_findings = rpt_mod.normalize_and_dedupe_findings(ctx.context)
    risk = rpt_mod.compute_risk_score(unified_findings)
    ctx.context["unified_findings"] = unified_findings
    ctx.context["risk_score"] = risk

    csv_path = ctx.run_dir / "findings.csv"
    rpt_mod.write_findings_csv(csv_path, unified_findings)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    html_path = ctx.run_dir / f"report_{stamp}.html"
    md_path = ctx.run_dir / f"report_{stamp}.md"
    json_path = ctx.run_dir / f"report_{stamp}.json"
    pdf_path = ctx.run_dir / f"report_{stamp}.pdf"

    report_payload = {
        "run": ctx.run_dir.name,
        "playbook": ctx.playbook.name,
        "started": ctx.started,
        "ended": datetime.now().isoformat(),
        "risk_score": risk,
        "unified_findings": unified_findings,
        "rfc3161_timestamp": ts_res,
        "gpg_signature": gpg_sig,
        "context": {k: v for k, v in ctx.context.items() if k != "onion_html"},
        "manifest": manifest,
    }
    json_path.write_text(json.dumps(report_payload, indent=2, default=str), encoding="utf-8")
    md_path.write_text(_render_markdown_report(ctx, manifest, ts_res), encoding="utf-8")
    html_path.write_text(_render_html_report(ctx, manifest, ts_res), encoding="utf-8")
    pdf_created = rpt_mod.render_pdf_from_html(html_path, pdf_path)

    bundle_path = ctx.run_dir / "evidence_bundle.zip"
    extra_files = [manifest_path, stix_path, csv_path, html_path, md_path, json_path, ctx.run_dir / "run.log"]
    if pdf_created:
        extra_files.append(pdf_created)
    for maybe in (ts_res.get("tsq"), ts_res.get("tsr"), gpg_sig):
        if maybe:
            extra_files.append(Path(maybe))
    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in extra_files:
            if fpath and fpath.exists():
                zf.write(fpath, arcname=fpath.name)
        for p in sorted(ctx.evidence_dir.glob("**/*")):
            if p.is_file():
                zf.write(p, arcname=str(Path("evidence") / p.relative_to(ctx.evidence_dir)))
    bundle_sha = _sha256(bundle_path)
    (ctx.run_dir / "evidence_bundle.zip.sha256").write_text(f"{bundle_sha}  evidence_bundle.zip\n")

    seal_note = ", RFC3161 sealed" if ts_res.get("ok") else ""
    pdf_note = "+PDF" if pdf_created else ""
    return StepResult(
        status="ok",
        summary=f"Posture {risk['posture_score']}/100 (Grade {risk['grade']}), {len(unified_findings)} finding(s), {len(manifest_items)} artifacts, HTML{pdf_note}+CSV+STIX+.zip{seal_note}",
        data={
            "manifest": str(manifest_path),
            "report_html": str(html_path),
            "report_pdf": str(pdf_created) if pdf_created else None,
            "findings_csv": str(csv_path),
            "stix2_bundle": str(stix_path),
            "evidence_bundle": str(bundle_path),
            "evidence_bundle_sha256": bundle_sha,
            "rfc3161_ok": bool(ts_res.get("ok")),
            "risk_score": risk,
        },
        artifacts=[str(manifest_path), str(stix_path), str(csv_path), str(html_path), str(bundle_path)],
        logs=[
            f"posture score: {risk['posture_score']}/100 (Grade {risk['grade']}) | {risk['counts']}",
            f"manifest: {manifest_path}",
            f"pdf: {pdf_created or 'skipped'}",
            f"rfc3161: {'OK' if ts_res.get('ok') else ts_res.get('error', 'skipped')}",
            f"bundle: {bundle_path} (sha256: {bundle_sha[:16]}...)",
        ],
    )


def _render_markdown_report(ctx: RunContext, manifest: Dict[str, Any], ts_res: Dict[str, Any]) -> str:
    c = ctx.context
    lines = [
        f"# Ragnarok Forensic & VA Report — {ctx.playbook.name}",
        f"- **Run ID**: `{ctx.run_dir.name}`",
        f"- **Target**: `{c.get('onion_url') or c.get('container_image') or c.get('iac_repo') or 'N/A'}`",
        f"- **Tor Exit IP**: `{c.get('tor_ip', 'N/A')}`",
        f"- **RFC 3161 Timestamp**: `{'Verified (.tsr attached)' if ts_res.get('ok') else 'Not applied'}`",
        "",
    ]
    if c.get("fingerprint"):
        fp = c["fingerprint"]
        lines += [
            "## Infrastructure Fingerprint",
            f"- **Technologies**: {', '.join(fp.get('technologies') or []) or 'N/A'}",
            f"- **Favicon MurmurHash3 (Shodan)**: `{fp.get('favicon_mmh3')}` | **SHA-256**: `{fp.get('favicon_sha256')}`",
            f"- **Clock Skew**: `{fp.get('clock_skew_seconds')}s` | **404 Hash**: `{fp.get('error_404_sha256')}`",
            "",
        ]
    if c.get("onion_open_ports"):
        lines += ["## Hidden Service Open Ports", "| Port | Connect (ms) | Banner |", "| :--- | ---: | :--- |"]
        for p in c["onion_open_ports"]:
            lines.append(f"| {p['port']} | {p.get('connect_ms', '')} | `{(p.get('banner') or '')[:80]}` |")
        lines.append("")
    if c.get("opsec_findings"):
        lines += ["## OPSEC & Security Header Findings", "| Severity | Category | Finding | Detail |", "| :--- | :--- | :--- | :--- |"]
        for f in c["opsec_findings"]:
            lines.append(f"| {f['severity'].upper()} | {f['category']} | {f['title']} | `{f['detail']}` |")
        lines.append("")
    if c.get("nuclei_findings"):
        lines += ["## Nuclei VA Findings", "| Severity | Template | Name | Matched |", "| :--- | :--- | :--- | :--- |"]
        for nf in c["nuclei_findings"]:
            lines.append(f"| {nf['severity'].upper()} | `{nf['id']}` | {nf['name']} | `{nf['matched_at']}` |")
        lines.append("")
    lines += ["## Evidence Manifest (SHA-256)", "| File | Size | SHA-256 |", "| :--- | ---: | :--- |"]
    for item in manifest["items"]:
        lines.append(f"| `{item['filename']}` | {item['size']} | `{item['sha256']}` |")
    return "\n".join(lines) + "\n"


def _render_html_report(ctx: RunContext, manifest: Dict[str, Any], ts_res: Dict[str, Any]) -> str:
    import html as html_mod
    esc = lambda v: html_mod.escape(str(v)) if v is not None else "N/A"
    c = ctx.context
    sections = []

    risk = c.get("risk_score") or {"posture_score": 100, "grade": "A", "counts": {}, "total": 0}
    sections.append(f"""
    <div class="card">
      <h2>Executive Summary &amp; Run Metadata</h2>
      <p><strong>Posture Score:</strong> <code>{esc(risk.get('posture_score'))}/100 (Grade {esc(risk.get('grade'))})</code> | <strong>Unified Findings:</strong> {esc(risk.get('total'))} ({esc(risk.get('counts'))})</p>
      <p><strong>Playbook:</strong> {esc(ctx.playbook.name)} | <strong>Run ID:</strong> <code>{esc(ctx.run_dir.name)}</code></p>
      <p><strong>Target:</strong> <code>{esc(c.get('onion_url') or c.get('external_target') or c.get('container_image') or c.get('iac_repo') or 'N/A')}</code></p>
      <p><strong>HTTP Status:</strong> {esc(c.get('onion_status_code'))} | <strong>Title:</strong> {esc(c.get('onion_title'))} | <strong>Tor Exit:</strong> <code>{esc(c.get('tor_ip'))}</code></p>
      <p><strong>Chain of Custody:</strong> RFC 3161 TSA = <code>{'SEALED (.tsr)' if ts_res.get('ok') else 'Not sealed'}</code> | STIX 2.1 = <code>stix2_bundle.json</code> | CSV = <code>findings.csv</code></p>
    </div>""")

    if c.get("unified_findings"):
        u_rows = "".join(
            f"<tr><td><span class='sev-{esc(f['severity'])}'>{esc(f['severity'].upper())}</span></td>"
            f"<td>{esc(f['source'])}</td><td><code>{esc(f['id'])}</code></td><td>{esc(f['title'])}</td><td>{esc(f.get('remediation', ''))}</td></tr>"
            for f in c["unified_findings"][:100]
        )
        sections.append(f"<div class='card'><h2>Unified Audit Findings ({len(c['unified_findings'])})</h2><table><tr><th>Severity</th><th>Source</th><th>ID</th><th>Title</th><th>Remediation</th></tr>{u_rows}</table></div>")

    if c.get("cross_target_matches"):
        m_items = "".join(f"<li><code>{esc(m['pivot_type'])}={esc(m['pivot_value'])}</code> matched {len(m['matched_targets'])} other target(s)</li>" for m in c["cross_target_matches"])
        sections.append(f"<div class='card'><h2>Cross-Target Correlations</h2><ul>{m_items}</ul></div>")

    if c.get("screenshot"):
        sections.append(f"""
        <div class="card"><h2>Captured Screenshot</h2>
        <img src="/runs/{esc(ctx.run_dir.name)}/file/evidence/{esc(c['screenshot'])}" style="max-width:100%;border-radius:6px;border:1px solid #30363d;"></div>""")

    if c.get("fingerprint"):
        fp = c["fingerprint"]
        sections.append(f"""
        <div class="card"><h2>Infrastructure Fingerprint</h2>
        <p><strong>Technologies:</strong> {esc(', '.join(fp.get('technologies') or []))}</p>
        <p><strong>Shodan Favicon Hash (mmh3):</strong> <code>{esc(fp.get('favicon_mmh3'))}</code> | <strong>SHA-256:</strong> <code>{esc(fp.get('favicon_sha256'))}</code></p>
        <p><strong>Clock Skew:</strong> <code>{esc(fp.get('clock_skew_seconds'))}s</code> | <strong>404 Hash:</strong> <code>{esc(fp.get('error_404_sha256'))}</code></p></div>""")

    if c.get("onion_open_ports"):
        rows = "".join(f"<tr><td>{esc(p['port'])}</td><td>{esc(p.get('connect_ms'))} ms</td><td><code>{esc((p.get('banner') or '')[:120])}</code></td></tr>" for p in c["onion_open_ports"])
        sections.append(f"<div class='card'><h2>Hidden Service Open Ports</h2><table><tr><th>Port</th><th>Latency</th><th>Banner</th></tr>{rows}</table></div>")

    if c.get("opsec_findings"):
        rows = "".join(
            f"<tr><td><span class='sev-{esc(f['severity'])}'>{esc(f['severity'].upper())}</span></td>"
            f"<td>{esc(f['category'])}</td><td>{esc(f['title'])}</td><td><code>{esc(f['detail'])}</code></td></tr>"
            for f in c["opsec_findings"]
        )
        sections.append(f"<div class='card'><h2>OPSEC &amp; Header Audit ({len(c['opsec_findings'])})</h2><table><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr>{rows}</table></div>")

    if c.get("snapshot_diff") and c["snapshot_diff"].get("has_previous"):
        sd = c["snapshot_diff"]
        rows = "".join(f"<li><code>{esc(json.dumps(ch))}</code></li>" for ch in sd.get("changes", []))
        sections.append(f"<div class='card'><h2>Snapshot Diff vs {esc(sd['previous_run'])} ({sd['change_count']} change(s))</h2><ul>{rows or '<li>No changes detected</li>'}</ul></div>")

    if c.get("nuclei_findings"):
        rows = "".join(
            f"<tr><td><span class='sev-{esc(f['severity'])}'>{esc(f['severity'].upper())}</span></td>"
            f"<td><code>{esc(f['id'])}</code></td><td>{esc(f['name'])}</td><td><code>{esc(f['matched_at'])}</code></td></tr>"
            for f in c["nuclei_findings"]
        )
        sections.append(f"<div class='card'><h2>Nuclei VA Findings ({len(c['nuclei_findings'])})</h2><table><tr><th>Severity</th><th>Template</th><th>Name</th><th>Matched</th></tr>{rows}</table></div>")

    ev_rows = "".join(f"<tr><td><code>{esc(i['filename'])}</code></td><td>{esc(i['size'])}</td><td><code>{esc(i['sha256'])}</code></td></tr>" for i in manifest["items"])
    sections.append(f"<div class='card'><h2>Forensic Evidence Manifest ({len(manifest['items'])} items)</h2><table><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr>{ev_rows}</table></div>")

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Ragnarok Report - {esc(ctx.run_dir.name)}</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;padding:2rem;line-height:1.5;}}
.wrap{{max-width:1100px;margin:0 auto;}}h1,h2{{color:#58a6ff;margin-bottom:.6rem;}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.2rem;margin:1rem 0;}}
table{{width:100%;border-collapse:collapse;font-size:.9rem;}}th,td{{text-align:left;padding:.5rem;border-bottom:1px solid #30363d;word-break:break-word;}}
th{{color:#58a6ff;}}code{{background:#1c232c;padding:.15rem .4rem;border-radius:4px;font-size:.85rem;}}
.sev-critical,.sev-high{{color:#f85149;font-weight:700;}}.sev-medium{{color:#d29922;font-weight:700;}}.sev-low,.sev-info{{color:#3fb950;}}</style>
</head><body><div class="wrap"><h1>&#9889; Ragnarok Forensic &amp; VA Report</h1>{''.join(sections)}</div></body></html>"""


@step("debug.set_context")
def debug_set_context(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return StepResult(status="ok", summary=f"Set {len(params)} context key(s)", data=dict(params))


@step("debug.echo")
def debug_echo(ctx: RunContext, params: Dict[str, Any]) -> StepResult:
    return StepResult(status="ok", summary=str(params.get("message", "")))
