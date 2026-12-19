#!/usr/bin/env python3
"""
Ragnarok Phase 4: Unified findings normalization, deduplication, risk scoring,
OpenVAS/GVM XML ingestion, and Executive + Technical PDF/HTML/CSV reporting.
"""

from __future__ import annotations

import csv
import html as html_mod
import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}


def parse_gvm_xml(xml_path: Path) -> List[Dict[str, Any]]:
    """Parse Greenbone/OpenVAS XML report into normalized findings."""
    findings: List[Dict[str, Any]] = []
    if not xml_path.exists():
        return findings
    try:
        root = ET.parse(xml_path).getroot()
        for res in root.findall(".//result"):
            threat = (res.findtext("threat") or "Log").strip().lower()
            sev_map = {"high": "high", "medium": "medium", "low": "low", "log": "info"}
            sev = sev_map.get(threat, "info")
            score_txt = (res.findtext("severity") or "0").strip()
            try:
                if float(score_txt) >= 9.0:
                    sev = "critical"
            except ValueError:
                pass
            nvt = res.find("nvt")
            oid = nvt.get("oid", "") if nvt is not None else ""
            findings.append({
                "source": "openvas",
                "severity": sev,
                "id": oid or "gvm-finding",
                "title": (res.findtext("name") or "OpenVAS Finding")[:160],
                "asset": f"{(res.findtext('host') or '').strip()} {(res.findtext('port') or '').strip()}".strip(),
                "detail": (res.findtext("description") or "")[:200],
                "remediation": "Patch or remediate per Greenbone NVT guidance.",
            })
    except Exception:
        pass
    return findings


def normalize_and_dedupe_findings(context: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Collect findings from all steps into one normalized, deduplicated, severity-sorted list."""
    raw: List[Dict[str, Any]] = []

    for f in context.get("opsec_findings") or []:
        raw.append({
            "source": "opsec_audit",
            "severity": (f.get("severity") or "info").lower(),
            "id": f"opsec-{f.get('category', 'check')}",
            "title": f.get("title", ""),
            "asset": context.get("onion_url") or "",
            "detail": f.get("detail", ""),
            "remediation": "Harden web server headers and eliminate clearnet resource leakage.",
        })

    for f in context.get("nuclei_findings") or []:
        raw.append({
            "source": "nuclei",
            "severity": (f.get("severity") or "info").lower(),
            "id": f.get("id", ""),
            "title": f.get("name") or f.get("title") or f.get("id", ""),
            "asset": f.get("matched_at") or context.get("onion_url") or "",
            "detail": f.get("detail", ""),
            "remediation": "Remediate vulnerability per Nuclei template reference.",
        })

    for key in ("js_findings", "headers_cookies_findings", "web_scanner_findings", "gvm_findings"):
        for f in context.get(key) or []:
            raw.append({
                "source": f.get("source", key),
                "severity": (f.get("severity") or "info").lower(),
                "id": f.get("id", ""),
                "title": f.get("title", ""),
                "asset": f.get("asset") or context.get("onion_url") or "",
                "detail": f.get("detail", ""),
                "remediation": f.get("remediation", ""),
            })

    seen = set()
    deduped: List[Dict[str, Any]] = []
    for item in raw:
        sig = (item["severity"], item["id"], item["title"], item["asset"])
        if sig in seen:
            continue
        seen.add(sig)
        deduped.append(item)

    deduped.sort(key=lambda x: (SEV_ORDER.get(x["severity"], 9), x["source"], x["id"]))
    return deduped


def compute_risk_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute a 0-100 posture score (100 = cleanest, 0 = critical exposure) and grade."""
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    penalty = 0
    for f in findings:
        sev = f.get("severity", "info")
        if sev in counts:
            counts[sev] += 1
        penalty += SEV_WEIGHT.get(sev, 0)
    score = max(0, 100 - min(100, penalty))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"posture_score": score, "grade": grade, "counts": counts, "total": len(findings)}


def write_findings_csv(csv_path: Path, findings: List[Dict[str, Any]]) -> Path:
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["severity", "source", "id", "title", "asset", "detail", "remediation"])
        w.writeheader()
        w.writerows(findings)
    return csv_path


def render_pdf_from_html(html_path: Path, pdf_path: Path) -> Optional[Path]:
    """Render an Executive + Technical PDF report from HTML using headless Chromium."""
    browser = shutil.which("chromium") or shutil.which("google-chrome")
    if not browser or not html_path.exists():
        return None
    try:
        subprocess.run(
            [browser, "--headless", "--disable-gpu", "--no-sandbox",
             f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri()],
            capture_output=True, timeout=45,
        )
        if pdf_path.exists() and pdf_path.stat().st_size > 0:
            return pdf_path
    except Exception:
        pass
    return None
