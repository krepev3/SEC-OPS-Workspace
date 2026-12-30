"""Shared tool URL persistence, conflict handling, and the write API boundary."""

import http.client
import json
import shutil
import tempfile
import threading
import unittest
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from backup_utils import project_files
from portable_secops import APP_ROOT, PortableSecOpsHandler
from tool_links import LinkConflict, ToolLinks, validate_url
from admin_auth import AdminAuth


class ToolLinksTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        shutil.copy2(APP_ROOT / "catalog.js", self.root / "catalog.js")
        self.links = ToolLinks(self.root)
        self.defaults = self.links.snapshot()["links"]

    def update(self, tool_id, url, previous=None):
        return self.links.update({"toolId": tool_id, "url": url,
                                  "previousUrl": previous or self.defaults[tool_id]})

    def test_supports_lan_external_paths_ports_and_ipv6_but_rejects_unsafe_urls(self):
        for value in ["https://entra.microsoft.com/#home", "http://172.16.1.2:8084/newscan",
                      "https://spiderfoot.internal:8443/path?q=one%20two#scan", "http://[fd00::1]:8084/"]:
            self.assertEqual(validate_url(value), value)
        for value in [None, {}, "", "172.16.1.2:8084", "//host/path", "javascript:alert(1)",
                      "file:///etc/passwd", "https:///path", "https://user:pass@host/", "https://@host/",
                      "https://host:0", "https://host:65536", "https://host:", "https://host/a b",
                      "https://host/\n", "https://host\\other", "https://[invalid]/", "https://ho%73t/"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_url(value)

    def test_save_reload_and_restore_default_are_shared_and_in_project_backups(self):
        changed = "http://172.16.1.20:8084/newscan"
        result = self.update("spiderfoot-cti", changed)
        self.assertTrue(result["ok"])
        self.assertEqual(ToolLinks(self.root).snapshot()["links"]["spiderfoot-cti"], changed)
        self.assertEqual(result["links"]["entra-id"], self.defaults["entra-id"])
        self.assertIn(self.root / "tool-links.json", project_files(self.root))
        result = self.update("spiderfoot-cti", None, changed)
        self.assertEqual(result["links"]["spiderfoot-cti"], self.defaults["spiderfoot-cti"])
        self.assertEqual(json.loads(self.links.path.read_text())["overrides"], {})
        self.assertEqual(list(self.root.glob(".tool-links-*")), [])

    def test_stale_editor_cannot_overwrite_newer_url_and_other_tools_are_preserved(self):
        self.update("entra-id", "https://entra.microsoft.com/#dashboard")
        with self.assertRaises(LinkConflict):
            self.update("entra-id", "https://example.org/")
        result = self.update("spiderfoot-cti", "http://spiderfoot.internal:8084/")
        self.assertEqual(result["links"]["entra-id"], "https://entra.microsoft.com/#dashboard")

    def test_internal_pages_and_invalid_payloads_never_write_settings(self):
        for payload in [{}, [], None, {"toolId": "../catalog", "url": "https://example.org", "previousUrl": ""},
                        {"toolId": "monthly-intelligence", "url": "https://example.org", "previousUrl": "/monthly-intelligence.html"},
                        {"toolId": "entra-id", "url": "javascript:alert(1)", "previousUrl": self.defaults["entra-id"]}]:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.links.update(payload)
        self.assertFalse(self.links.path.exists())

    def test_failed_atomic_save_and_invalid_existing_file_preserve_original(self):
        self.update("entra-id", "https://entra.microsoft.com/#dashboard")
        original = self.links.path.read_bytes()
        with patch("tool_links.os.replace", side_effect=PermissionError), self.assertRaises(OSError):
            self.update("spiderfoot-cti", "http://spiderfoot.internal:8084/")
        self.assertEqual(self.links.path.read_bytes(), original)
        self.assertEqual(list(self.root.glob(".tool-links-*")), [])
        self.links.path.write_text("invalid JSON")
        with self.assertRaises(OSError):
            self.update("spiderfoot-cti", "http://spiderfoot.internal:8084/")
        self.assertEqual(self.links.path.read_text(), "invalid JSON")

    def server(self):
        class QuietHandler(PortableSecOpsHandler):
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(self.root)))
        server.tool_links = self.links
        server.admin_auth = AdminAuth(self.root)
        server.admin_auth.set_password("test-admin-password-12345")
        token, _ = server.admin_auth.login("test-admin-password-12345", "test")
        self.admin_cookie = "secops-admin-local=" + token
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        self.addCleanup(connection.close)
        return server, connection

    def test_http_write_guards_roundtrip_conflict_and_private_settings_path(self):
        server, connection = self.server()
        origin = f"http://127.0.0.1:{server.server_port}"
        headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json",
                   "X-SECOPS-Action": "tool-link-update", "Cookie": self.admin_cookie}
        payload = json.dumps({"toolId": "spiderfoot-cti", "url": "http://spiderfoot.internal:8084/",
                              "previousUrl": self.defaults["spiderfoot-cti"]})
        for overrides, expected in [({"Origin": "http://other.test"}, 403), ({"Origin": ""}, 403),
                                    ({"Sec-Fetch-Site": "cross-site"}, 403), ({"X-SECOPS-Action": ""}, 403),
                                    ({"Content-Type": "text/plain"}, 415), ({}, 200), ({}, 409)]:
            connection.request("POST", "/api/tool-links", body=payload, headers=headers | overrides)
            response = connection.getresponse()
            self.assertEqual(response.status, expected)
            response.read()
        connection.request("GET", "/api/tool-links", headers={"Cookie":self.admin_cookie})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        self.assertEqual(json.loads(response.read())["links"]["spiderfoot-cti"], "http://spiderfoot.internal:8084/")
        for path, request_headers, expected in [("/api/tool-links", {"Sec-Fetch-Site": "cross-site"}, 403),
                                                 ("/tool-links.json", {}, 404)]:
            connection.request("GET", path, headers={"Cookie":self.admin_cookie,**request_headers})
            response = connection.getresponse()
            self.assertEqual(response.status, expected)
            response.read()

    def test_http_malformed_payload_and_unavailable_store_do_not_report_saved(self):
        server, connection = self.server()
        headers = {"Origin": f"http://127.0.0.1:{server.server_port}", "Content-Type": "application/json",
                   "X-SECOPS-Action": "tool-link-update", "Cookie": self.admin_cookie}
        for body in ["{", "null", "[]", "{}", "1"]:
            connection.request("POST", "/api/tool-links", body=body, headers=headers)
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            self.assertFalse(json.loads(response.read())["ok"])
        self.links.path.write_text("invalid JSON")
        connection.request("GET", "/api/tool-links", headers={"Cookie":self.admin_cookie})
        response = connection.getresponse()
        self.assertEqual(response.status, 503)
        response.read()


if __name__ == "__main__":
    unittest.main()
