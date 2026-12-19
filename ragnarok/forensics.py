#!/usr/bin/env python3
"""
Ragnarok court-/IR-grade forensic preservation, threat-intel export & diffing.

Covers:
- ISO 28500 WARC/1.0 archive generation (`archive.warc.gz`) preserving exact
  HTTP request/response transcripts without external dependencies
- Embedded media/PDF/document EXIF & metadata extraction via `exiftool`
- RFC 3161 trusted timestamping (`openssl ts` -> FreeTSA) & optional GPG signing
- STIX 2.1 JSON bundle generation for MISP / OpenCTI / SIEM ingestion
- Longitudinal snapshot diffing against the previous run for the same target
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import requests


# ---------------------------------------------------------------------------
# ISO 28500 WARC/1.0 Archival (pure Python, gzipped per-record)
# ---------------------------------------------------------------------------

def _warc_record(rec_type: str, headers: Dict[str, str], payload: bytes) -> bytes:
    rec_id = f"<urn:uuid:{uuid.uuid4()}>"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "WARC/1.0",
        f"WARC-Type: {rec_type}",
        f"WARC-Record-ID: {rec_id}",
        f"WARC-Date: {now}",
    ]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    lines.append(f"Content-Length: {len(payload)}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
    return head + payload + b"\r\n\r\n"


def write_warc_archive(
    out_path: Path,
    url: str,
    status_code: int,
    resp_headers: Dict[str, str],
    body_bytes: bytes,
    user_agent: str = "Ragnarok/2.0",
) -> Path:
    """Write a compliant gzipped WARC/1.0 archive containing warcinfo + request + response."""
    parsed = urlparse(url)
    req_path = parsed.path or "/"
    if parsed.query:
        req_path += f"?{parsed.query}"

    warcinfo_payload = (
        f"software: Ragnarok Forensic Orchestrator\r\n"
        f"format: WARC File Format 1.0\r\n"
        f"conformsTo: http://bibnum.bnf.fr/WARC/WARC_ISO_28500_version1_latestdraft.pdf\r\n"
    ).encode("utf-8")

    req_payload = (
        f"GET {req_path} HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        f"User-Agent: {user_agent}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")

    hdr_lines = [f"HTTP/1.1 {status_code} OK"]
    for k, v in (resp_headers or {}).items():
        hdr_lines.append(f"{k}: {v}")
    resp_payload = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("utf-8", errors="replace") + body_bytes

    r1 = _warc_record("warcinfo", {"Content-Type": "application/warc-fields"}, warcinfo_payload)
    r2 = _warc_record("request", {"WARC-Target-URI": url, "Content-Type": "application/http; msgtype=request"}, req_payload)
    r3 = _warc_record("response", {"WARC-Target-URI": url, "Content-Type": "application/http; msgtype=response"}, resp_payload)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        for rec in (r1, r2, r3):
            f.write(gzip.compress(rec))
    return out_path


# ---------------------------------------------------------------------------
# Embedded Media / Document EXIF & Metadata Audit
# ---------------------------------------------------------------------------

_MEDIA_EXT_RE = re.compile(
    r'\.(?:jpg|jpeg|png|gif|webp|tiff|pdf|docx|xlsx|pptx|odt)(?:[?#][^\s"\']*)?$',
    re.IGNORECASE,
)

_INTERESTING_EXIF_KEYS = (
    "Author", "Creator", "Producer", "Software", "ModifyDate", "CreateDate",
    "DateTimeOriginal", "GPSLatitude", "GPSLongitude", "GPSPosition",
    "Comment", "Title", "Subject", "Artist", "Copyright", "Make", "Model",
    "TimeZone", "HostComputer", "PDFVersion",
)


def audit_embedded_media_exif(
    base_url: str,
    html: str,
    session: requests.Session,
    media_dir: Path,
    max_files: int = 8,
    max_bytes: int = 4 * 1024 * 1024,
) -> Dict[str, Any]:
    """Download linked images/documents over Tor SOCKS5h and extract metadata via exiftool."""
    media_dir.mkdir(parents=True, exist_ok=True)
    candidates = []
    seen = set()
    for raw in re.findall(r'(?:src|href)=["\']([^"\']+)["\']', html or "", re.IGNORECASE):
        if not _MEDIA_EXT_RE.search(raw):
            continue
        full = urljoin(base_url, raw)
        parsed = urlparse(full)
        # Only fetch media hosted on the same .onion (never clearnet!)
        if parsed.hostname != urlparse(base_url).hostname:
            continue
        if full not in seen:
            seen.add(full)
            candidates.append(full)
        if len(candidates) >= max_files:
            break

    downloaded: List[Path] = []
    for idx, url in enumerate(candidates, 1):
        try:
            r = session.get(url, timeout=20, stream=True)
            if r.status_code != 200:
                continue
            data = b""
            for chunk in r.iter_content(chunk_size=16384):
                data += chunk
                if len(data) > max_bytes:
                    data = b""
                    break
            if not data:
                continue
            ext = Path(urlparse(url).path).suffix[:10] or ".bin"
            dest = media_dir / f"asset_{idx:02d}{ext}"
            dest.write_bytes(data)
            downloaded.append(dest)
        except Exception:
            continue

    records: List[Dict[str, Any]] = []
    if downloaded and shutil.which("exiftool"):
        try:
            proc = subprocess.run(
                ["exiftool", "-json", "-q", *[str(p) for p in downloaded]],
                capture_output=True, text=True, timeout=30,
            )
            raw_meta = json.loads(proc.stdout or "[]")
            for item in raw_meta:
                interesting = {k: item[k] for k in _INTERESTING_EXIF_KEYS if k in item}
                records.append({
                    "file": Path(item.get("SourceFile", "")).name,
                    "mime": item.get("MIMEType"),
                    "interesting_metadata": interesting,
                })
        except Exception:
            pass

    return {
        "candidates_found": len(candidates),
        "downloaded_count": len(downloaded),
        "exiftool_available": shutil.which("exiftool") is not None,
        "records": records,
    }


# ---------------------------------------------------------------------------
# RFC 3161 Trusted Timestamping & Optional GPG Signing
# ---------------------------------------------------------------------------

def rfc3161_timestamp(target_file: Path, tsa_url: str = "https://freetsa.org/tsr") -> Dict[str, Any]:
    """Generate an RFC 3161 timestamp query (.tsq) and fetch a signed token (.tsr)."""
    res: Dict[str, Any] = {"ok": False, "tsq": None, "tsr": None, "tsa_url": tsa_url, "error": None}
    if not shutil.which("openssl"):
        res["error"] = "openssl not installed"
        return res

    tsq_path = target_file.with_suffix(target_file.suffix + ".tsq")
    tsr_path = target_file.with_suffix(target_file.suffix + ".tsr")
    proc = subprocess.run(
        ["openssl", "ts", "-query", "-data", str(target_file), "-sha256", "-cert", "-out", str(tsq_path)],
        capture_output=True, text=True, timeout=15,
    )
    if proc.returncode != 0 or not tsq_path.exists():
        res["error"] = (proc.stderr or "openssl ts -query failed")[:150]
        return res
    res["tsq"] = str(tsq_path)

    try:
        r = requests.post(
            tsa_url,
            data=tsq_path.read_bytes(),
            headers={"Content-Type": "application/timestamp-query"},
            timeout=15,
        )
        if r.status_code == 200 and r.content:
            tsr_path.write_bytes(r.content)
            res["tsr"] = str(tsr_path)
            res["ok"] = True
        else:
            res["error"] = f"TSA returned HTTP {r.status_code}"
    except Exception as e:
        res["error"] = str(e)[:150]
    return res


def gpg_detach_sign(target_file: Path, key_id: Optional[str] = None) -> Optional[str]:
    """Create an ASCII-armored detached GPG signature if a secret key is available."""
    if not shutil.which("gpg"):
        return None
    asc_path = target_file.with_suffix(target_file.suffix + ".asc")
    cmd = ["gpg", "--batch", "--yes", "--armor", "--detach-sign", "-o", str(asc_path)]
    if key_id:
        cmd += ["-u", key_id]
    cmd.append(str(target_file))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    return str(asc_path) if proc.returncode == 0 and asc_path.exists() else None


# ---------------------------------------------------------------------------
# STIX 2.1 Threat-Intel Bundle Export
# ---------------------------------------------------------------------------

def build_stix2_bundle(run_name: str, context: Dict[str, Any]) -> Dict[str, Any]:
    """Construct a valid STIX 2.1 JSON bundle from Ragnarok run context."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: List[Dict[str, Any]] = []
    object_refs: List[str] = []

    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'ragnarok.mjolnirsecurity.com')}"
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": "Mjolnir Security - Ragnarok",
        "identity_class": "organization",
    })

    def _add(obj: Dict[str, Any]):
        objects.append(obj)
        object_refs.append(obj["id"])

    onion_url = context.get("onion_url")
    if onion_url:
        host = urlparse(onion_url).hostname or onion_url
        _add({
            "type": "domain-name",
            "spec_version": "2.1",
            "id": f"domain-name--{uuid.uuid4()}",
            "value": host,
        })

    for cand in context.get("leaked_ip_candidates", []) or []:
        ip = cand.get("ip")
        if ip:
            _add({
                "type": "ipv4-addr",
                "spec_version": "2.1",
                "id": f"ipv4-addr--{uuid.uuid4()}",
                "value": ip,
            })

    iocs = context.get("extracted_iocs") or {}
    for email_addr in (iocs.get("emails") or [])[:30]:
        _add({
            "type": "email-addr",
            "spec_version": "2.1",
            "id": f"email-addr--{uuid.uuid4()}",
            "value": email_addr,
        })
    for onion in (iocs.get("onion_v3") or iocs.get("onion_urls") or [])[:30]:
        _add({
            "type": "domain-name",
            "spec_version": "2.1",
            "id": f"domain-name--{uuid.uuid4()}",
            "value": onion,
        })
    for wallet_key, label in (("bitcoin_legacy", "BTC"), ("bitcoin_bech32", "BTC"), ("monero", "XMR"), ("ethereum", "ETH")):
        for addr in (iocs.get(wallet_key) or [])[:15]:
            _add({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "name": f"{label} wallet observed on {onion_url or run_name}",
                "pattern_type": "stix",
                "pattern": f"[x-crypto-wallet:address = '{addr}']",
                "valid_from": now,
            })

    if object_refs:
        objects.append({
            "type": "report",
            "spec_version": "2.1",
            "id": f"report--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": f"Ragnarok Forensic Report: {run_name}",
            "published": now,
            "report_types": ["threat-report", "observed-data"],
            "object_refs": object_refs,
        })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


# ---------------------------------------------------------------------------
# Longitudinal Snapshot Diffing
# ---------------------------------------------------------------------------

def diff_against_previous_run(runs_dir: Path, current_run_dir: Path, current_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Compare current run context against the most recent previous run for the same onion_url."""
    target = current_ctx.get("onion_url")
    if not target or not runs_dir.exists():
        return {"has_previous": False}

    prev_ctx = None
    prev_run_name = None
    candidates = sorted(
        (d for d in runs_dir.iterdir() if d.is_dir() and d.resolve() != current_run_dir.resolve()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for d in candidates:
        ctx_file = d / "context.json"
        if not ctx_file.exists():
            continue
        try:
            data = json.loads(ctx_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if data.get("onion_url") == target:
            prev_ctx = data
            prev_run_name = d.name
            break

    if prev_ctx is None:
        return {"has_previous": False}

    changes: List[Dict[str, Any]] = []
    for field in ("onion_status_code", "onion_title", "onion_server", "favicon_mmh3", "favicon_sha256", "leaked_ip"):
        old_v = prev_ctx.get(field)
        new_v = current_ctx.get(field)
        if old_v != new_v:
            changes.append({"field": field, "previous": old_v, "current": new_v})

    old_iocs = set((prev_ctx.get("extracted_iocs") or {}).get("onion_v3") or [])
    new_iocs = set((current_ctx.get("extracted_iocs") or {}).get("onion_v3") or [])
    added_onions = sorted(new_iocs - old_iocs)
    removed_onions = sorted(old_iocs - new_iocs)
    if added_onions or removed_onions:
        changes.append({"field": "onion_v3_iocs", "added": added_onions, "removed": removed_onions})

    return {
        "has_previous": True,
        "previous_run": prev_run_name,
        "change_count": len(changes),
        "changes": changes,
    }
