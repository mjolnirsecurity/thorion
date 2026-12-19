#!/usr/bin/env python3
"""Unit tests for Thorion nftables ruleset & Ragnarok playbook engine/server."""

import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import thorion
from ragnarok import engine, server, steps


class TestThorionNftables(unittest.TestCase):
    def test_nft_ruleset_ordering_and_ssh_safeguard(self):
        cfg = thorion.ThorionConfig()
        tm = thorion.TorManager(cfg)
        thorion.TOR_UID = 123
        with patch.dict("os.environ", {"SSH_CONNECTION": "10.20.30.1 54321 10.20.30.51 22"}):
            rules = tm.build_nft_ruleset()

        # .onion VirtualAddrNetworkIPv4 MUST be redirected BEFORE RFC1918 return
        idx_onion = rules.index("10.192.0.0/10")
        idx_rfc1918_nat = rules.index("ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return")
        self.assertLess(idx_onion, idx_rfc1918_nat)

        # Tor UID exemption MUST appear BEFORE DNS redirect, and DNS redirect BEFORE oif "lo" return
        nat_section = rules.split("chain nat_output")[1]
        self.assertLess(nat_section.index("meta skuid 123 return"), nat_section.index("udp dport 53 redirect"))
        self.assertLess(nat_section.index("udp dport 53 redirect"), nat_section.index('oif "lo" return'))

        # SSH safeguard present
        self.assertIn("10.20.30.1/32", rules)
        self.assertIn("tcp dport 22 accept", rules)


class TestRagnarokEngine(unittest.TestCase):
    def test_playbooks_load(self):
        books = engine.list_playbooks()
        ids = [b.id for b in books]
        self.assertIn("onion_recon", ids)
        self.assertIn("onion_va_audit", ids)
        self.assertIn("onion_full_forensics", ids)
        self.assertIn("va_container_audit", ids)
        self.assertIn("va_iac_audit", ids)

    def test_evaluate_when_and_clauses(self):
        scope = {"context": {"leaked_ip": "1.2.3.4"}, "params": {"allow_direct_scan": "no"}}
        self.assertFalse(engine.evaluate_when("context.leaked_ip and params.allow_direct_scan", scope))
        scope["params"]["allow_direct_scan"] = "yes"
        self.assertTrue(engine.evaluate_when("context.leaked_ip and params.allow_direct_scan", scope))
        self.assertFalse(engine.evaluate_when("not context.leaked_ip", scope))

    def test_forensics_collect_creates_bundle_and_reports(self):
        pb = engine.Playbook(id="test_pb", name="Test PB", steps=[
            {"uses": "debug.set_context", "with": {"onion_url": "http://example.onion", "onion_status_code": 200}},
            {"uses": "forensics.collect"},
        ])
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(engine, "RUNS_DIR", Path(tmp)):
                events = list(engine.run_playbook(pb, {}))
                end_ev = [e for e in events if e["kind"] == "run_end"][0]
                self.assertEqual(end_ev["status"], "ok")
                run_dir = Path(end_ev["run_dir"])
                self.assertTrue((run_dir / "manifest.json").exists())
                self.assertTrue((run_dir / "evidence_bundle.zip").exists())
                self.assertTrue(list(run_dir.glob("report_*.html")))
                with zipfile.ZipFile(run_dir / "evidence_bundle.zip") as zf:
                    names = zf.namelist()
                    self.assertIn("manifest.json", names)


class TestRagnarokServer(unittest.TestCase):
    def test_routes_and_traversal_guard(self):
        app = server.create_app({})
        client = app.test_client()
        self.assertEqual(client.get("/").status_code, 200)
        res = client.get("/api/playbooks")
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(len(res.get_json()["playbooks"]), 5)
        self.assertEqual(client.get("/playbook/onion_va_audit").status_code, 200)
        self.assertIn(client.get("/runs/../../etc/report").status_code, (400, 404))


if __name__ == "__main__":
    unittest.main()
