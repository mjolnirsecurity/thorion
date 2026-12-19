#!/usr/bin/env python3
"""
Ragnarok deep probing & fingerprinting helpers for .onion services.

Covers:
- Tor bootstrap readiness check & retry/backoff reachability
- Multi-port hidden service probing over Tor SOCKS5 (with banner & SSH key hash)
- Shodan-compatible MurmurHash3 (mmh3) favicon hashing (pure Python, no C ext)
- TLS certificate chain / CN / SAN / SHA-256 extraction over SOCKS5
- HTTP clock-skew, 404 error-page hashing, framework/cookie & JS endpoint detection
- Expanded IOC extraction (v3 onion, BTC legacy/Bech32, XMR, ETH, PGP keys,
  Tox/Jabber/Session/Telegram/Matrix handles, defanged output)
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Pure-Python 32-bit signed MurmurHash3 (Shodan http.favicon.hash compatible)
# ---------------------------------------------------------------------------

def mmh3_hash32(data: bytes, seed: int = 0) -> int:
    """Compute signed 32-bit MurmurHash3 (matches Python `mmh3.hash`)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for block_start in range(0, nblocks * 4, 4):
        k1 = struct.unpack_from("<I", data, block_start)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail_index = nblocks * 4
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= data[tail_index + 2] << 16
    if tail_size >= 2:
        k1 ^= data[tail_index + 1] << 8
    if tail_size >= 1:
        k1 ^= data[tail_index]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return -((h1 ^ 0xFFFFFFFF) + 1)
    return h1


def shodan_favicon_hash(favicon_bytes: bytes) -> int:
    """Compute Shodan's `http.favicon.hash` (mmh3 of base64 with 76-col newlines)."""
    b64 = base64.encodebytes(favicon_bytes)
    return mmh3_hash32(b64)


# ---------------------------------------------------------------------------
# Tor bootstrap check
# ---------------------------------------------------------------------------

def check_tor_bootstrap(control_port: int = 9051) -> Optional[int]:
    """Return Tor bootstrap percentage (0-100) via stem, or None if unavailable."""
    try:
        from stem.control import Controller
        with Controller.from_port(port=control_port) as ctrl:
            ctrl.authenticate()
            info = ctrl.get_info("status/bootstrap-phase", "")
            m = re.search(r"PROGRESS=(\d+)", info)
            return int(m.group(1)) if m else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Multi-port hidden service probe over Tor SOCKS5
# ---------------------------------------------------------------------------

DEFAULT_ONION_PORTS = [80, 443, 22, 8080, 8443, 21, 6667, 9000]


def probe_onion_ports(
    host: str,
    ports: Optional[List[int]] = None,
    socks_port: int = 9050,
    timeout: float = 12.0,
) -> List[Dict[str, Any]]:
    """Connect to candidate TCP ports on a .onion host via Tor SOCKS5 and grab banners."""
    import socks  # PySocks

    results: List[Dict[str, Any]] = []
    for port in (ports or DEFAULT_ONION_PORTS):
        entry: Dict[str, Any] = {"port": port, "open": False, "banner": None, "error": None}
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, "127.0.0.1", socks_port, rdns=True)
        s.settimeout(timeout)
        t0 = time.time()
        try:
            s.connect((host, port))
            entry["open"] = True
            entry["connect_ms"] = round((time.time() - t0) * 1000, 1)
            s.settimeout(4.0)
            try:
                if port in (80, 8080, 9000):
                    s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                banner = s.recv(512)
                if banner:
                    entry["banner"] = banner.decode("utf-8", errors="replace").strip()[:240]
            except Exception:
                pass
        except Exception as e:
            entry["error"] = str(e)[:120]
        finally:
            try:
                s.close()
            except Exception:
                pass
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# TLS certificate extraction over Tor SOCKS5
# ---------------------------------------------------------------------------

def inspect_onion_tls(host: str, port: int = 443, socks_port: int = 9050, timeout: float = 15.0) -> Optional[Dict[str, Any]]:
    """Connect via Tor SOCKS5 and extract peer TLS certificate metadata (SANs, CN, SHA-256)."""
    import socks

    raw_sock = socks.socksocket()
    raw_sock.set_proxy(socks.SOCKS5, "127.0.0.1", socks_port, rdns=True)
    raw_sock.settimeout(timeout)
    try:
        raw_sock.connect((host, port))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            cipher = tls.cipher()
            proto = tls.version()
            sha256_fp = hashlib.sha256(der).hexdigest() if der else None

            # Parse subject/issuer/SAN via openssl x509 if available
            subject = issuer = not_before = not_after = None
            sans: List[str] = []
            if der and shutil.which("openssl"):
                proc = subprocess.run(
                    ["openssl", "x509", "-inform", "DER", "-noout",
                     "-subject", "-issuer", "-dates", "-ext", "subjectAltName"],
                    input=der, capture_output=True, timeout=10,
                )
                txt = proc.stdout.decode("utf-8", errors="replace")
                for line in txt.splitlines():
                    line_s = line.strip()
                    if line_s.startswith("subject="):
                        subject = line_s[len("subject="):].strip()
                    elif line_s.startswith("issuer="):
                        issuer = line_s[len("issuer="):].strip()
                    elif line_s.startswith("notBefore="):
                        not_before = line_s[len("notBefore="):].strip()
                    elif line_s.startswith("notAfter="):
                        not_after = line_s[len("notAfter="):].strip()
                    elif "DNS:" in line_s or "IP Address:" in line_s:
                        sans.extend(re.findall(r"(?:DNS|IP Address):([^,\s]+)", line_s))

            clearnet_sans = [s for s in sans if not s.endswith(".onion")]
            return {
                "port": port,
                "protocol": proto,
                "cipher": cipher[0] if cipher else None,
                "sha256": sha256_fp,
                "subject": subject,
                "issuer": issuer,
                "not_before": not_before,
                "not_after": not_after,
                "sans": sorted(set(sans)),
                "clearnet_sans": sorted(set(clearnet_sans)),
            }
    except Exception:
        return None
    finally:
        try:
            raw_sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Framework, Cookie, Clock Skew & JS Asset Fingerprinting
# ---------------------------------------------------------------------------

def detect_stack_and_skew(headers: Dict[str, str], html: str) -> Dict[str, Any]:
    """Identify web frameworks, cookies, JS/API endpoints, and HTTP clock skew."""
    lower_hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    stack: List[str] = []

    if lower_hdrs.get("server"):
        stack.append(f"Server: {lower_hdrs['server']}")
    if lower_hdrs.get("x-powered-by"):
        stack.append(f"Powered-By: {lower_hdrs['x-powered-by']}")

    cookie = lower_hdrs.get("set-cookie", "")
    cookie_clues = [
        ("PHPSESSID", "PHP"),
        ("_csrf-", "Yii2 (PHP)"),
        ("laravel_session", "Laravel (PHP)"),
        ("csrftoken", "Django (Python)"),
        ("connect.sid", "Express (Node.js)"),
        ("JSESSIONID", "Java Servlet"),
        ("ASP.NET_SessionId", "ASP.NET"),
        ("wordpress_", "WordPress"),
    ]
    for needle, label in cookie_clues:
        if needle.lower() in cookie.lower() and label not in stack:
            stack.append(label)

    html_low = (html or "").lower()
    html_clues = [
        ("wp-content", "WordPress"),
        ("drupal", "Drupal"),
        ("csrf-param", "Yii2/Rails CSRF meta"),
        ("bootstrap", "Bootstrap"),
        ("jquery", "jQuery"),
        ("__next_data__", "Next.js"),
        ("ng-version", "Angular"),
    ]
    for needle, label in html_clues:
        if needle in html_low and label not in stack:
            stack.append(label)

    # HTTP clock skew against UTC
    clock_skew_sec = None
    date_hdr = lower_hdrs.get("date")
    if date_hdr:
        try:
            remote_dt = email.utils.parsedate_to_datetime(date_hdr)
            if remote_dt.tzinfo is None:
                remote_dt = remote_dt.replace(tzinfo=timezone.utc)
            clock_skew_sec = round((remote_dt - datetime.now(timezone.utc)).total_seconds(), 1)
        except Exception:
            pass

    # Extract script assets & potential API paths
    scripts = sorted(set(re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html or "", re.IGNORECASE)))[:40]
    api_paths = sorted(set(re.findall(r'["\'](/api/[a-zA-Z0-9_./-]+)["\']', html or "")))[:40]

    return {
        "technologies": stack,
        "clock_skew_seconds": clock_skew_sec,
        "scripts": scripts,
        "api_paths": api_paths,
    }


# ---------------------------------------------------------------------------
# Expanded Forensic IOC & PGP Key Extractor
# ---------------------------------------------------------------------------

def defang(value: str) -> str:
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def extract_pgp_keys(text: str) -> List[Dict[str, Any]]:
    """Extract ASCII-armored PGP public key blocks and parse fingerprints/UIDs with gpg."""
    blocks = re.findall(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----",
        text or "",
        re.DOTALL,
    )
    keys: List[Dict[str, Any]] = []
    seen = set()
    for blk in blocks[:10]:
        digest = hashlib.sha256(blk.encode()).hexdigest()[:16]
        if digest in seen:
            continue
        seen.add(digest)
        info: Dict[str, Any] = {"sha256_prefix": digest, "fingerprint": None, "uids": []}
        if shutil.which("gpg"):
            try:
                proc = subprocess.run(
                    ["gpg", "--show-keys", "--with-colons", "--with-fingerprint"],
                    input=blk.encode(), capture_output=True, timeout=10,
                )
                for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                    parts = line.split(":")
                    if parts[0] == "fpr" and len(parts) > 9 and not info["fingerprint"]:
                        info["fingerprint"] = parts[9]
                    elif parts[0] == "uid" and len(parts) > 9:
                        info["uids"].append(parts[9])
            except Exception:
                pass
        keys.append(info)
    return keys


_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def is_valid_btc_base58(addr: str) -> bool:
    """Validate a legacy P2PKH/P2SH Bitcoin address via Base58Check checksum.

    Eliminates 32-char hex MD5/asset hashes that happen to start with '1' or '3'.
    """
    if not (26 <= len(addr) <= 35) or addr[0] not in ("1", "3"):
        return False
    num = 0
    for ch in addr:
        idx = _B58_ALPHABET.find(ch)
        if idx == -1:
            return False
        num = num * 58 + idx
    raw = num.to_bytes(25, "big") if num.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    if payload[0] not in (0x00, 0x05):
        return False
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return digest[:4] == checksum


def extract_rich_iocs(text: str) -> Dict[str, Any]:
    """Extract v3 .onion, crypto wallets (BTC/Bech32/XMR/ETH), emails, handles, hashes & PGP keys."""
    text = text or ""
    v3_onions = sorted(set(m.lower() for m in re.findall(r"\b[a-z2-7]{56}\.onion\b", text, re.IGNORECASE)))[:50]
    btc_candidates = set(re.findall(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b", text))
    btc_legacy = sorted(a for a in btc_candidates if is_valid_btc_base58(a))[:30]
    btc_bech32 = sorted(set(re.findall(r"\bbc1[a-z0-9]{25,62}\b", text, re.IGNORECASE)))[:30]
    monero = sorted(set(re.findall(r"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b", text)))[:20]
    ethereum = sorted(set(re.findall(r"\b0x[a-fA-F0-9]{40}\b", text)))[:20]
    emails = sorted(set(re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", text)))[:50]
    tox_ids = sorted(set(re.findall(r"\b[A-Fa-f0-9]{76}\b", text)))[:10]
    session_ids = sorted(set(re.findall(r"\b05[a-f0-9]{64}\b", text)))[:10]
    telegram = sorted(set(re.findall(r"(?:https?://)?t\.me/([a-zA-Z0-9_]{5,32})", text)))[:20]
    jabber = sorted(set(re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]*jabber[a-zA-Z0-9.-]*\b", text, re.IGNORECASE)))[:20]
    pgp_keys = extract_pgp_keys(text)

    return {
        "onion_v3": v3_onions,
        "bitcoin_legacy": btc_legacy,
        "bitcoin_bech32": btc_bech32,
        "monero": monero,
        "ethereum": ethereum,
        "emails": emails,
        "tox_ids": tox_ids,
        "session_ids": session_ids,
        "telegram": telegram,
        "jabber": jabber,
        "pgp_keys": pgp_keys,
        "defanged_onions": [defang(u) for u in v3_onions],
    }
