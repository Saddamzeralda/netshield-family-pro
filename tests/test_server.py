"""Automated unit and integration tests for Router & Parental Control Guard."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import server  # noqa: E402


class TestRouterGuardHelpers(unittest.TestCase):
    """Unit tests for pure helper functions."""

    def test_classify_family_dns(self) -> None:
        res = server._classify_dns("1.1.1.3", "192.168.1.1")
        self.assertTrue(res["is_family_safe"])
        self.assertEqual(res["category"], "family")

    def test_classify_unfiltered_dns(self) -> None:
        res = server._classify_dns("8.8.8.8", "192.168.1.1")
        self.assertFalse(res["is_family_safe"])
        self.assertEqual(res["category"], "unfiltered")

    def test_classify_router_dns(self) -> None:
        res = server._classify_dns("192.168.1.1", "192.168.1.1")
        self.assertIsNone(res["is_family_safe"])
        self.assertEqual(res["category"], "router")

    def test_detect_router_brand(self) -> None:
        self.assertEqual(
            server._detect_router_brand("TP-Link Wireless Router", None, ""),
            "TP-Link",
        )
        self.assertEqual(
            server._detect_router_brand(None, "HuaweiHomeGateway", ""),
            "Huawei",
        )

    def test_invalid_domain_rejected(self) -> None:
        with self.assertRaises(ValueError):
            server.test_domain_filtering("not a valid domain!!")


class TestRouterGuardHTTP(unittest.TestCase):
    """Integration tests against a live ephemeral server instance."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.GuardRequestHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _get_json(self, path: str) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        with urllib.request.urlopen(url, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_static_assets_served(self) -> None:
        for path in ("/", "/styles.css", "/app.js"):
            url = f"http://127.0.0.1:{self.port}{path}"
            with urllib.request.urlopen(url, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertGreater(len(resp.read()), 100)

    def test_health_endpoint(self) -> None:
        status, data = self._get_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")

    def test_network_overview_and_devices(self) -> None:
        status, overview = self._get_json("/api/network/overview")
        self.assertEqual(status, 200)
        self.assertIn("gateway_ip", overview)
        self.assertIn("dns_servers", overview)
        self.assertIn("safety_score", overview)
        self.assertIn("recommendations", overview)
        self.assertIn("router", overview)

        d_status, devices = self._get_json("/api/network/devices")
        self.assertEqual(d_status, 200)
        self.assertIn("devices", devices)
        self.assertIsInstance(devices["devices"], list)

    def test_dns_test_endpoint(self) -> None:
        status, res = self._post_json("/api/dns/test", {"domain": "example.com"})
        self.assertEqual(status, 200)
        self.assertEqual(res["domain"], "example.com")
        self.assertIn("system_dns", res)
        self.assertIn("cloudflare_family", res)

    def test_live_domains_and_nextdns_config(self) -> None:
        status, snap = self._get_json("/api/live/domains")
        self.assertEqual(status, 200)
        self.assertIn("adguard", snap)
        self.assertIn("nextdns", snap)
        self.assertIn("local_cache", snap)
        self.assertIsInstance(snap["local_cache"], list)

        c_status, cfg = self._get_json("/api/nextdns/config")
        self.assertEqual(c_status, 200)
        self.assertIn("profile_id", cfg)

        a_status, ag_cfg = self._get_json("/api/adguard/config")
        self.assertEqual(a_status, 200)
        self.assertIn("url", ag_cfg)

        url = f"http://127.0.0.1:{self.port}/api/adguard/config"
        req = urllib.request.Request(
            url,
            data=json.dumps({"url": "ftp://bad-url"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)

    def test_license_endpoint_and_favicon(self) -> None:
        status, lic = self._get_json("/api/license")
        self.assertEqual(status, 200)
        self.assertIn("activated", lic)

        url = f"http://127.0.0.1:{self.port}/favicon.svg"
        with urllib.request.urlopen(url, timeout=5) as resp:
            self.assertEqual(resp.status, 200)

        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/license",
            data=json.dumps({"key": "BAD-KEY"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(bad_req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)

    def test_router_config_endpoint(self) -> None:
        status, cfg = self._get_json("/api/router/config")
        self.assertEqual(status, 200)
        self.assertIn("username", cfg)
        self.assertIn("has_password", cfg)
        self.assertIn("auto_connect", cfg)

    def test_device_label_validation(self) -> None:
        url = f"http://127.0.0.1:{self.port}/api/network/devices/label"
        req = urllib.request.Request(
            url,
            data=json.dumps({"mac": "INVALID", "label": "test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
