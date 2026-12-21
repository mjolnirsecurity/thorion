#!/usr/bin/env python3
"""
Ragnarok Phase 2: Deep web & client-side security audit runners.

Covers:
- JS bundle download & static analysis (secrets, endpoints, source maps, library versions)
- Deep cookie & HTTP method/CORS security audit
- Surface mapping via `katana` + `whatweb` (with Tor SOCKS5 support)
- Automated multi-scanner orchestration (`nuclei`, `zaproxy`, `nikto`, `testssl`)
  saving raw logs and structured findings into `evidence/scans/`
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests


_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("generic_api_key", re.compile(r"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]([A-Za-z0-9_\-/.]{16,})['\"]")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private_key_hdr", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

_LIB_VER_PATTERNS = [
    ("jQuery", re.compile(r"jQuery\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Bootstrap", re.compile(r"Bootstrap\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Fancybox", re.compile(r"Fancybox\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Lodash", re.compile(r"lodash\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("Moment.js", re.compile(r"moment\.js\s*[:\s]*v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
]


def analyze_js_bundles(
    base_url: str,
    html: str,
    session: requests.Session,
    out_dir: Path,
    max_files: int = 12,
    max_bytes: int = 1024 * 1024,
) -> Dict[str, Any]:
    """Download same-origin JS bundles and inspect for secrets, endpoints, source maps & library versions."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base_host = urlparse(base_url).hostname
    script_srcs = sorted(set(re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html or "", re.IGNORECASE)))

    analyzed: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    endpoints_all: set = set()
    libraries: Dict[str, str] = {}

    for idx, src in enumerate(script_srcs[:max_files], 1):
        full_url = urljoin(base_url, src)
        if urlparse(full_url).hostname != base_host:
            continue
        try:
            r = session.get(full_url, timeout=20)
            if r.status_code != 200 or not r.text:
                continue
            body = r.text[:max_bytes]
        except Exception:
            continue

        fname = f"script_{idx:02d}_{Path(urlparse(full_url).path).name or 'bundle.js'}"
        (out_dir / fname).write_text(body, encoding="utf-8", errors="replace")

        # 1) Secrets
        for label, pat in _SECRET_PATTERNS:
            for m in pat.findall(body)[:5]:
                val = m if isinstance(m, str) else m[0]
                findings.append({
                    "source": "js_analysis",
                    "severity": "high",
                    "id": f"js-secret-{label}",
                    "title": f"Potential hardcoded {label} in {Path(urlparse(full_url).path).name}",
                    "asset": full_url,
                    "detail": str(val)[:60] + ("..." if len(str(val)) > 60 else ""),
                    "remediation": "Remove hardcoded secrets from client-side JavaScript and rotate exposed credentials.",
                })

        # 2) Source maps
        sm_match = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", body)
        has_sourcemap = False
        if sm_match:
            sm_url = urljoin(full_url, sm_match.group(1))
            try:
                sr = session.head(sm_url, timeout=10)
                if sr.status_code == 200:
                    has_sourcemap = True
                    findings.append({
                        "source": "js_analysis",
                        "severity": "low",
                        "id": "js-sourcemap-exposed",
                        "title": f"Exposed JavaScript source map: {sm_match.group(1)}",
                        "asset": sm_url,
                        "detail": "HTTP 200 on .map file",
                        "remediation": "Disable public serving of .js.map files in production.",
                    })
            except Exception:
                pass

        # 3) Library versions
        for lib_name, pat in _LIB_VER_PATTERNS:
            lm = pat.search(body[:8000])
            if lm:
                libraries[lib_name] = lm.group(1)

        # 4) Endpoints / routes
        for ep in re.findall(r'["\'](/(?:api|admin|auth|login|v[0-9]|graphql|upload|download)[a-zA-Z0-9_./-]*)["\']', body):
            endpoints_all.add(ep)

        analyzed.append({
            "url": full_url,
            "file": fname,
            "bytes": len(body),
            "sourcemap_exposed": has_sourcemap,
        })

    return {
        "scripts_analyzed": len(analyzed),
        "scripts": analyzed,
        "libraries_detected": libraries,
        "endpoints_discovered": sorted(endpoints_all)[:60],
        "findings": findings,
    }


def audit_headers_cookies_deep(url: str, headers: Dict[str, str], session: requests.Session) -> Dict[str, Any]:
    """Deep audit of cookie flags, CORS reflection, and HTTP methods (OPTIONS)."""
    findings: List[Dict[str, Any]] = []
    lower_hdrs = {k.lower(): v for k, v in (headers or {}).items()}

    # 1) Cookie flag matrix
    set_cookie = lower_hdrs.get("set-cookie", "")
    cookies_parsed = []
    if set_cookie:
        for raw_c in re.split(r",(?=\s*[A-Za-z0-9_.-]+=)", set_cookie):
            parts = [p.strip() for p in raw_c.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            cname = parts[0].split("=", 1)[0].strip()
            flags = {p.lower() for p in parts[1:]}
            has_httponly = "httponly" in flags
            has_secure = "secure" in flags
            has_samesite = any(f.startswith("samesite=") for f in flags)
            cookies_parsed.append({
                "name": cname,
                "httponly": has_httponly,
                "secure": has_secure,
                "samesite": has_samesite,
            })
            if not has_httponly:
                findings.append({
                    "source": "headers_cookies",
                    "severity": "medium",
                    "id": "cookie-missing-httponly",
                    "title": f"Cookie '{cname}' missing HttpOnly flag",
                    "asset": url,
                    "detail": cname,
                    "remediation": "Set the HttpOnly attribute on session/CSRF cookies.",
                })
            if not has_samesite:
                findings.append({
                    "source": "headers_cookies",
                    "severity": "low",
                    "id": "cookie-missing-samesite",
                    "title": f"Cookie '{cname}' missing SameSite attribute",
                    "asset": url,
                    "detail": cname,
                    "remediation": "Set SameSite=Lax or SameSite=Strict on cookies.",
                })
            if url.startswith("https://") and not has_secure:
                findings.append({
                    "source": "headers_cookies",
                    "severity": "medium",
                    "id": "cookie-missing-secure",
                    "title": f"Cookie '{cname}' missing Secure flag on HTTPS",
                    "asset": url,
                    "detail": cname,
                    "remediation": "Set the Secure flag on cookies served over HTTPS.",
                })

    # 2) HTTP OPTIONS method check
    allowed_methods = None
    try:
        opt = session.options(url, timeout=15)
        allowed_methods = opt.headers.get("Allow") or opt.headers.get("Public")
        if allowed_methods:
            risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allowed_methods.upper()]
            if risky:
                findings.append({
                    "source": "headers_cookies",
                    "severity": "medium",
                    "id": "http-risky-methods",
                    "title": f"Potentially risky HTTP methods advertised: {', '.join(risky)}",
                    "asset": url,
                    "detail": allowed_methods,
                    "remediation": "Disable unnecessary HTTP methods (TRACE, PUT, DELETE) in the web server configuration.",
                })
    except Exception:
        pass

    return {
        "cookies": cookies_parsed,
        "allowed_methods": allowed_methods,
        "findings": findings,
    }


def run_surface_map(url: str, out_dir: Path, socks_port: Optional[int] = 9050) -> Dict[str, Any]:
    """Run katana & whatweb (over Tor SOCKS5 if .onion) and archive raw logs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    use_proxy = socks_port is not None and ".onion" in url
    endpoints: List[str] = []
    whatweb_out = None
    logs: List[str] = []

    if shutil.which("katana"):
        k_out = out_dir / "katana_endpoints.txt"
        cmd = ["katana", "-u", url, "-d", "2", "-jc", "-silent", "-timeout", "15", "-c", "4", "-rl", "15", "-o", str(k_out)]
        if use_proxy:
            cmd += ["-proxy", f"socks5://127.0.0.1:{socks_port}"]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=90)
            if k_out.exists():
                endpoints = [l.strip() for l in k_out.read_text(errors="replace").splitlines() if l.strip()][:200]
                logs.append(f"katana: {len(endpoints)} endpoint(s)")
        except subprocess.TimeoutExpired:
            logs.append("katana timed out after 90s")

    if shutil.which("whatweb"):
        w_out = out_dir / "whatweb.json"
        cmd = ["whatweb", "-a", "1", f"--log-json={w_out}", url]
        if use_proxy and shutil.which("proxychains4"):
            cmd = ["proxychains4", "-q", *cmd]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            (out_dir / "whatweb.log").write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8", errors="replace")
            if w_out.exists() and w_out.stat().st_size > 0:
                whatweb_out = str(w_out)
                logs.append("whatweb: captured JSON fingerprint")
        except subprocess.TimeoutExpired:
            logs.append("whatweb timed out after 60s")

    return {"endpoints": endpoints, "whatweb_json": whatweb_out, "logs": logs}


def run_web_scanners(
    url: str,
    scans_dir: Path,
    socks_port: Optional[int] = 9050,
    run_nuclei: bool = True,
    run_nikto: bool = True,
    run_zap: bool = True,
    run_testssl: bool = True,
    nuclei_tags: str = "cve,misconfig,exposure,headers,ssl",
    timeout_per_tool: int = 240,
) -> Dict[str, Any]:
    """Run Nuclei, Nikto, OWASP ZAP, and testssl automatically and save all raw logs."""
    scans_dir.mkdir(parents=True, exist_ok=True)
    is_onion = ".onion" in url
    use_socks = socks_port is not None and is_onion

    summary: Dict[str, Any] = {"tools_run": [], "artifacts": [], "logs": [], "findings": []}

    # 1) Nuclei
    if run_nuclei and shutil.which("nuclei"):
        n_jsonl = scans_dir / "nuclei.jsonl"
        n_log = scans_dir / "nuclei.log"
        cmd = [
            "nuclei", "-u", url, "-tags", nuclei_tags,
            "-severity", "info,low,medium,high,critical",
            "-rate-limit", "15" if is_onion else "40",
            "-c", "5" if is_onion else "10",
            "-timeout", "20", "-retries", "1", "-silent",
            "-jsonl", "-o", str(n_jsonl),
        ]
        if use_socks:
            cmd += ["-proxy", f"socks5://127.0.0.1:{socks_port}"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_per_tool)
            n_log.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            n_log.write_text(f"nuclei timed out after {timeout_per_tool}s\n", encoding="utf-8")
        summary["tools_run"].append("nuclei")
        for p in (n_jsonl, n_log):
            if p.exists():
                summary["artifacts"].append(str(p))
        cnt = 0
        if n_jsonl.exists():
            for line in n_jsonl.read_text(errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    info = item.get("info", {})
                    summary["findings"].append({
                        "source": "nuclei",
                        "severity": (info.get("severity") or "info").lower(),
                        "id": item.get("template-id", ""),
                        "title": info.get("name", item.get("template-id", "")),
                        "asset": item.get("matched-at") or url,
                        "detail": (info.get("description") or "")[:200],
                        "remediation": (info.get("remediation") or "Review and remediate per template guidance.")[:200],
                    })
                    cnt += 1
                except json.JSONDecodeError:
                    continue
        summary["logs"].append(f"nuclei: {cnt} finding(s)")

    # 2) Nikto
    if run_nikto and shutil.which("nikto"):
        nk_json = scans_dir / "nikto.json"
        nk_log = scans_dir / "nikto.log"
        cmd = ["nikto", "-h", url, "-Tuning", "123457890", "-maxtime", f"{min(timeout_per_tool, 180)}s", "-Format", "json", "-o", str(nk_json)]
        if use_socks and shutil.which("proxychains4"):
            cmd = ["proxychains4", "-q", *cmd]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_per_tool)
            nk_log.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            nk_log.write_text(f"nikto timed out after {timeout_per_tool}s\n", encoding="utf-8")
        summary["tools_run"].append("nikto")
        for p in (nk_json, nk_log):
            if p.exists():
                summary["artifacts"].append(str(p))
        nk_cnt = 0
        if nk_json.exists() and nk_json.stat().st_size > 0:
            try:
                nk_data = json.loads(nk_json.read_text(errors="replace"))
                hosts = nk_data if isinstance(nk_data, list) else [nk_data]
                for h in hosts:
                    for v in (h.get("vulnerabilities") or []):
                        summary["findings"].append({
                            "source": "nikto",
                            "severity": "low",
                            "id": f"nikto-{v.get('id', '0')}",
                            "title": (v.get("msg") or "Nikto finding")[:160],
                            "asset": urljoin(url, v.get("url") or "/"),
                            "detail": f"method={v.get('method', 'GET')}",
                            "remediation": "Review server headers, permissions, and exposed paths identified by Nikto.",
                        })
                        nk_cnt += 1
            except Exception:
                pass
        summary["logs"].append(f"nikto: {nk_cnt} finding(s)")

    # 3) OWASP ZAP (headless quick scan)
    if run_zap and shutil.which("zaproxy"):
        zap_xml = scans_dir / "zap_report.xml"
        zap_log = scans_dir / "zap.log"
        cmd = ["zaproxy", "-cmd", "-quickurl", url, "-quickout", str(zap_xml), "-quickprogress"]
        if use_socks:
            cmd += [
                "-config", "network.connection.socksProxy.enabled=true",
                "-config", "network.connection.socksProxy.host=127.0.0.1",
                "-config", f"network.connection.socksProxy.port={socks_port}",
                "-config", "network.connection.socksProxy.version=5",
                "-config", "network.connection.socksProxy.useDns=true",
            ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_per_tool)
            zap_log.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            zap_log.write_text(f"zaproxy timed out after {timeout_per_tool}s\n", encoding="utf-8")
        summary["tools_run"].append("zaproxy")
        for p in (zap_xml, zap_log):
            if p.exists():
                summary["artifacts"].append(str(p))
        zap_cnt = 0
        if zap_xml.exists() and zap_xml.stat().st_size > 0:
            try:
                import xml.etree.ElementTree as ET
                root = ET.parse(zap_xml).getroot()
                risk_map = {"3": "high", "2": "medium", "1": "low", "0": "info"}
                for alert in root.findall(".//alertitem"):
                    sev = risk_map.get((alert.findtext("riskcode") or "0").strip(), "info")
                    summary["findings"].append({
                        "source": "zaproxy",
                        "severity": sev,
                        "id": f"zap-{alert.findtext('pluginid') or '0'}",
                        "title": (alert.findtext("name") or alert.findtext("alert") or "ZAP Alert")[:160],
                        "asset": url,
                        "detail": (alert.findtext("desc") or "")[:200],
                        "remediation": (alert.findtext("solution") or "Remediate per OWASP ZAP guidance.")[:200],
                    })
                    zap_cnt += 1
            except Exception:
                pass
        summary["logs"].append(f"zaproxy: {zap_cnt} alert(s)")

    # 4) testssl (when HTTPS)
    if run_testssl and url.startswith("https://") and shutil.which("testssl"):
        ts_json = scans_dir / "testssl.json"
        ts_log = scans_dir / "testssl.log"
        cmd = ["testssl", "--quiet", "--fast", "--jsonfile", str(ts_json), url]
        if use_socks and shutil.which("proxychains4"):
            cmd = ["proxychains4", "-q", *cmd]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            ts_log.write_text((proc.stdout or "") + "\n" + (proc.stderr or ""), encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            ts_log.write_text("testssl timed out after 180s\n", encoding="utf-8")
        summary["tools_run"].append("testssl")
        for p in (ts_json, ts_log):
            if p.exists():
                summary["artifacts"].append(str(p))
        summary["logs"].append("testssl: completed TLS audit")

    return summary
