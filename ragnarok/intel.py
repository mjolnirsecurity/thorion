#!/usr/bin/env python3
"""
Ragnarok Phase 1: Cross-run SQLite correlation index & external threat-intel enrichment.

- Stores every run's infrastructure pivots (favicon mmh3/SHA-256, 404 hash,
  Tox IDs, PGP fingerprints, v3 .onion links, leaked IPs) in `~/.ragnarok/index.db`
  and flags any pivot seen across multiple distinct targets.
- Optionally enriches pivots via Shodan, VirusTotal, and AlienVault OTX when
  API keys are configured in `~/.thorion/config.json` or environment variables.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests


def _init_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pivots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_name TEXT NOT NULL,
            target TEXT NOT NULL,
            pivot_type TEXT NOT NULL,
            pivot_value TEXT NOT NULL,
            seen_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pivot_tv ON pivots (pivot_type, pivot_value)")
    conn.commit()
    return conn


def index_and_correlate(db_path: Path, run_name: str, context: Dict[str, Any]) -> Dict[str, Any]:
    """Record current run's pivots and return cross-target correlations."""
    target = str(context.get("onion_url") or context.get("container_image") or context.get("iac_repo") or run_name)
    now = datetime.now().isoformat()

    pivots: List[tuple] = []
    fp = context.get("fingerprint") or {}
    if fp.get("favicon_mmh3") is not None:
        pivots.append(("favicon_mmh3", str(fp["favicon_mmh3"])))
    if fp.get("favicon_sha256"):
        pivots.append(("favicon_sha256", str(fp["favicon_sha256"])))
    if fp.get("error_404_sha256"):
        pivots.append(("error_404_sha256", str(fp["error_404_sha256"])))
    tls = fp.get("tls") or {}
    if tls.get("sha256"):
        pivots.append(("tls_cert_sha256", str(tls["sha256"])))

    for cand in context.get("leaked_ip_candidates") or []:
        if cand.get("ip"):
            pivots.append(("leaked_ip", str(cand["ip"])))

    iocs = context.get("extracted_iocs") or {}
    for tox in iocs.get("tox_ids") or []:
        pivots.append(("tox_id", tox))
    for onion in iocs.get("onion_v3") or []:
        pivots.append(("linked_onion", onion))
    for pgp in iocs.get("pgp_keys") or []:
        if pgp.get("fingerprint"):
            pivots.append(("pgp_fpr", pgp["fingerprint"]))

    matches: List[Dict[str, Any]] = []
    conn = _init_db(db_path)
    try:
        for ptype, pval in pivots:
            rows = conn.execute(
                "SELECT DISTINCT run_name, target, seen_at FROM pivots "
                "WHERE pivot_type = ? AND pivot_value = ? AND target != ? "
                "ORDER BY seen_at DESC LIMIT 10",
                (ptype, pval, target),
            ).fetchall()
            if rows:
                matches.append({
                    "pivot_type": ptype,
                    "pivot_value": pval,
                    "matched_targets": [{"run": r[0], "target": r[1], "seen_at": r[2]} for r in rows],
                })
            conn.execute(
                "INSERT INTO pivots (run_name, target, pivot_type, pivot_value, seen_at) VALUES (?, ?, ?, ?, ?)",
                (run_name, target, ptype, pval, now),
            )
        conn.commit()
    finally:
        conn.close()

    return {
        "pivots_indexed": len(pivots),
        "cross_target_matches": matches,
    }


def enrich_external(context: Dict[str, Any], config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Optionally query Shodan / VirusTotal / OTX if API keys are configured."""
    cfg = config or {}
    shodan_key = cfg.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY")
    vt_key = cfg.get("vt_api_key") or os.environ.get("VT_API_KEY")
    otx_key = cfg.get("otx_api_key") or os.environ.get("OTX_API_KEY")

    results: Dict[str, Any] = {
        "shodan": {"configured": bool(shodan_key), "matches": []},
        "virustotal": {"configured": bool(vt_key), "results": []},
        "otx": {"configured": bool(otx_key), "results": []},
    }

    fp = context.get("fingerprint") or {}
    mmh3_val = fp.get("favicon_mmh3")
    leaked_ip = context.get("leaked_ip")

    if shodan_key:
        queries = []
        if mmh3_val is not None:
            queries.append(f"http.favicon.hash:{mmh3_val}")
        if leaked_ip:
            queries.append(f"ip:{leaked_ip}")
        for q in queries:
            try:
                r = requests.get(
                    "https://api.shodan.io/shodan/host/search",
                    params={"key": shodan_key, "query": q, "minify": "true"},
                    timeout=15,
                )
                if r.status_code == 200:
                    data = r.json()
                    results["shodan"]["matches"].append({
                        "query": q,
                        "total": data.get("total", 0),
                        "hosts": [
                            {"ip": m.get("ip_str"), "port": m.get("port"), "org": m.get("org")}
                            for m in (data.get("matches") or [])[:10]
                        ],
                    })
            except Exception as e:
                results["shodan"]["matches"].append({"query": q, "error": str(e)[:120]})

    if vt_key and leaked_ip:
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{leaked_ip}",
                headers={"x-apikey": vt_key},
                timeout=15,
            )
            if r.status_code == 200:
                stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                results["virustotal"]["results"].append({"ip": leaked_ip, "stats": stats})
        except Exception as e:
            results["virustotal"]["results"].append({"ip": leaked_ip, "error": str(e)[:120]})

    if otx_key and leaked_ip:
        try:
            r = requests.get(
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{leaked_ip}/general",
                headers={"X-OTX-API-KEY": otx_key},
                timeout=15,
            )
            if r.status_code == 200:
                d = r.json()
                results["otx"]["results"].append({
                    "ip": leaked_ip,
                    "pulse_count": d.get("pulse_info", {}).get("count", 0),
                })
        except Exception as e:
            results["otx"]["results"].append({"ip": leaked_ip, "error": str(e)[:120]})

    return results
