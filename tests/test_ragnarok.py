#!/usr/bin/env python3
"""Unit tests for Thorion nftables ruleset & Ragnarok probing/forensics/server."""

import gzip
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import thorion
from ragnarok import audit, engine, forensics, intel, probing, reporting, server, steps


class TestThorionNftables(unittest.TestCase):
    def test_nft_ruleset_ordering_and_ssh_safeguard(self):
        cfg = thorion.ThorionConfig()
        tm = thorion.TorManager(cfg)
        thorion.TOR_UID = 123
        with patch.dict("os.environ", {"SSH_CONNECTION": "10.20.30.1 54321 10.20.30.51 22"}):
            rules = tm.build_nft_ruleset()

        idx_onion = rules.index("10.192.0.0/10")
        idx_rfc1918_nat = rules.index("ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return")
        self.assertLess(idx_onion, idx_rfc1918_nat)

        nat_section = rules.split("chain nat_output")[1]
        self.assertLess(nat_section.index("meta skuid 123 return"), nat_section.index("udp dport 53 redirect"))
        self.assertLess(nat_section.index("udp dport 53 redirect"), nat_section.index('oif "lo" return'))
        self.assertIn("10.20.30.1/32", rules)
        self.assertIn("tcp dport 22 accept", rules)


class TestProbingAndForensics(unittest.TestCase):
    def test_shodan_favicon_mmh3(self):
        # Deterministic signed 32-bit int
        h = probing.shodan_favicon_hash(b"hello favicon")
        self.assertIsInstance(h, int)
        self.assertEqual(h, probing.shodan_favicon_hash(b"hello favicon"))

    def test_stack_and_iocs(self):
        hdrs = {"Server": "nginx", "Set-Cookie": "_csrf-blog=abc; HttpOnly"}
        html = (
            '<script src="/app.js"></script>'
            'Contact admin@example.org or bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 '
            'and duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion'
        )
        stack = probing.detect_stack_and_skew(hdrs, html)
        self.assertIn("Yii2 (PHP)", stack["technologies"])
        self.assertIn("/app.js", stack["scripts"])

        iocs = probing.extract_rich_iocs(html)
        self.assertIn("admin@example.org", iocs["emails"])
        self.assertIn("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", iocs["bitcoin_bech32"])
        self.assertIn("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", iocs["onion_v3"])

        # Base58Check rejects 32-char hex MD5 hashes starting with 1 or 3, accepts valid BTC
        self.assertFalse(probing.is_valid_btc_base58("145faf22333cca21f7d582c15fa2d2a4"))
        self.assertFalse(probing.is_valid_btc_base58("35b528d57e25c9f9f497ad1511e915fc"))
        self.assertTrue(probing.is_valid_btc_base58("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))

    def test_warc_stix_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            warc_p = forensics.write_warc_archive(
                tmp_p / "archive.warc.gz",
                "http://example.onion/",
                200,
                {"Server": "nginx"},
                b"<html><body>ok</body></html>",
            )
            raw = gzip.decompress(warc_p.read_bytes())
            self.assertIn(b"WARC-Type: warcinfo", raw)
            self.assertIn(b"WARC-Type: response", raw)

            stix = forensics.build_stix2_bundle("run_1", {
                "onion_url": "http://example.onion",
                "extracted_iocs": {"emails": ["a@b.com"], "bitcoin_bech32": ["bc1qtestaddr1234567890123456789"]},
            })
            self.assertEqual(stix["type"], "bundle")
            types = {o["type"] for o in stix["objects"]}
            self.assertIn("domain-name", types)
            self.assertIn("email-addr", types)
            self.assertIn("report", types)

            # Snapshot diff
            prev = tmp_p / "20260101_000000_onion_recon"
            prev.mkdir()
            (prev / "context.json").write_text(json.dumps({
                "onion_url": "http://example.onion",
                "onion_title": "Old Title",
                "onion_status_code": 200,
            }))
            cur = tmp_p / "20260102_000000_onion_recon"
            cur.mkdir()
            diff = forensics.diff_against_previous_run(tmp_p, cur, {
                "onion_url": "http://example.onion",
                "onion_title": "New Title",
                "onion_status_code": 200,
            })
            self.assertTrue(diff["has_previous"])
            self.assertEqual(diff["change_count"], 1)


    def test_intel_correlation_and_reporting(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "index.db"
            r1 = intel.index_and_correlate(db, "run_1", {
                "onion_url": "http://site-a.onion",
                "fingerprint": {"favicon_mmh3": 1669177779},
            })
            self.assertEqual(r1["cross_target_matches"], [])
            r2 = intel.index_and_correlate(db, "run_2", {
                "onion_url": "http://site-b.onion",
                "fingerprint": {"favicon_mmh3": 1669177779},
            })
            self.assertEqual(len(r2["cross_target_matches"]), 1)
            self.assertEqual(r2["cross_target_matches"][0]["pivot_type"], "favicon_mmh3")

            findings = reporting.normalize_and_dedupe_findings({
                "onion_url": "http://site-b.onion",
                "opsec_findings": [{"category": "headers", "severity": "medium", "title": "Missing CSP", "detail": "csp"}],
                "web_scanner_findings": [
                    {"source": "nuclei", "severity": "high", "id": "cve-1", "title": "Test High", "asset": "http://site-b.onion"},
                    {"source": "nuclei", "severity": "high", "id": "cve-1", "title": "Test High", "asset": "http://site-b.onion"},
                ],
            })
            self.assertEqual(len(findings), 2)
            risk = reporting.compute_risk_score(findings)
            self.assertEqual(risk["counts"]["high"], 1)
            self.assertEqual(risk["counts"]["medium"], 1)
            self.assertLess(risk["posture_score"], 100)


class TestRagnarokEngineAndServer(unittest.TestCase):
    def test_playbooks_and_forensics_bundle(self):
        books = engine.list_playbooks()
        ids = [b.id for b in books]
        for expected in ("onion_recon", "onion_va_audit", "onion_full_forensics", "va_container_audit", "va_iac_audit"):
            self.assertIn(expected, ids)

        pb = engine.Playbook(id="test_pb", name="Test PB", steps=[
            {"uses": "debug.set_context", "with": {"onion_url": "http://example.onion", "onion_status_code": 200}},
            {"uses": "forensics.collect", "with": {"rfc3161": False}},
        ])
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(engine, "RUNS_DIR", Path(tmp)):
                events = list(engine.run_playbook(pb, {}))
                end_ev = [e for e in events if e["kind"] == "run_end"][0]
                self.assertEqual(end_ev["status"], "ok")
                run_dir = Path(end_ev["run_dir"])
                self.assertTrue((run_dir / "manifest.json").exists())
                self.assertTrue((run_dir / "stix2_bundle.json").exists())
                self.assertTrue((run_dir / "evidence_bundle.zip").exists())
                with zipfile.ZipFile(run_dir / "evidence_bundle.zip") as zf:
                    self.assertIn("stix2_bundle.json", zf.namelist())

    def test_routes_batch_and_traversal_guard(self):
        app = server.create_app({})
        client = app.test_client()
        self.assertEqual(client.get("/").status_code, 200)
        res = client.post("/batch", data={"pid": "onion_recon", "targets_text": "http://a.onion\nhttp://b.onion"})
        self.assertEqual(res.status_code, 302)
        self.assertIn("batch_id=", res.headers["Location"])
        self.assertIn(client.get("/runs/../../etc/report").status_code, (400, 404))


if __name__ == "__main__":
    unittest.main()
