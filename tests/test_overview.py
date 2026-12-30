from portal_test_support import sign_in_client
"""Behavior checks for local readings and the public overview contract."""

import http.client
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backup_utils import create_project_backup, project_files
from overview_status import OverviewStatus, card
from portable_secops import PortableSecOpsHandler


class QuietHandler(SimpleHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (ConnectionError, ssl.SSLError):
            # Certificate probes close after the handshake without sending HTTP.
            pass

    def log_message(self, *args):
        pass


class OverviewTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.supervisor = SimpleNamespace(bind_host="127.0.0.1", ports={"blue": 1, "red": 2},
                                          lock=threading.RLock(), processes={})
        self.status = OverviewStatus(self.root, self.supervisor, "localhost")

    def test_failed_check_is_isolated_and_concurrent_readers_share_cache(self):
        good = card("ok", "Ready", "Test reading", [], "Test hint")
        for name in ("services", "host", "terminals", "backups", "https"):
            setattr(self.status, name, Mock(return_value=good))
        self.status.https.side_effect = OSError("unavailable")
        readings = []
        threads = [threading.Thread(target=lambda: readings.append(self.status.snapshot())) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(readings), 5)
        self.assertTrue(all(reading is readings[0] for reading in readings))
        self.assertEqual(readings[0]["cards"]["https"]["state"], "unknown")
        self.assertEqual(readings[0]["cards"]["services"]["state"], "ok")
        self.status.services.assert_called_once()

    def service_output(self, health="healthy", enabled="enabled"):
        units = "\n\n".join(f"Id={unit}.service\nActiveState=active\nUnitFileState={enabled}"
                            for unit in ("secops-portal", "nginx", "docker", "avahi-daemon"))
        containers = [dict(Service=name, State="running", Health=health if name != "guacamole" else "")
                      for name in ("guacamole", "guacd", "postgres")]
        return units, containers

    def test_compose_json_array_and_json_lines_report_healthy_stack(self):
        units, containers = self.service_output()
        for output in (json.dumps(containers), "\n".join(json.dumps(item) for item in containers)):
            with self.subTest(output=output[:1]), patch("overview_status.run_command", side_effect=[units, output]):
                result = self.status.services()
                self.assertEqual(result["state"], "ok")
                self.assertEqual(result["value"], "7 / 7 ready")

    def test_unhealthy_container_and_disabled_boot_are_not_healthy(self):
        units, containers = self.service_output(health="unhealthy")
        with patch("overview_status.run_command", side_effect=[units, json.dumps(containers)]):
            self.assertEqual(self.status.services()["state"], "error")
        units, containers = self.service_output(enabled="disabled")
        with patch("overview_status.run_command", side_effect=[units, json.dumps(containers)]):
            self.assertEqual(self.status.services()["state"], "warning")

    def test_missing_platform_tools_are_unknown(self):
        with patch("overview_status.run_command", return_value=None):
            result = self.status.services()
        self.assertEqual(result["state"], "unknown")
        self.assertTrue(all(row["state"] == "unknown" for row in result["rows"]))

    def test_terminal_requires_both_live_process_and_reachable_listener(self):
        self.supervisor.processes = dict(blue=Mock(poll=Mock(return_value=None)),
                                         red=Mock(poll=Mock(return_value=1)))
        with patch("overview_status.socket.create_connection") as connect:
            result = self.status.terminals()
        connect.assert_called_once_with(("127.0.0.1", 1), timeout=0.5)
        self.assertEqual(result["value"], "1 / 2 ready")
        with patch("overview_status.socket.create_connection", side_effect=ConnectionRefusedError):
            self.assertEqual(self.status.terminals()["value"], "0 / 2 ready")

    def test_backup_ages_are_separate_and_old_zip_does_not_hide_missing_database(self):
        project = self.root / "secops-portal-backup-2026-01-01-000000.zip"
        project.write_bytes(b"project zip")
        old = time.time() - 8 * 86400
        os.utime(project, (old, old))
        reading = self.status.backups()
        self.assertEqual(reading["state"], "warning")
        self.assertIn("8d old", reading["rows"][0]["value"])
        self.assertEqual(reading["rows"][1]["value"], "Not recorded")
        database_root = self.root / "backups" / "guacamole"
        database_root.mkdir(parents=True)
        (database_root / "empty.dump").touch()
        (database_root / "linked.dump").symlink_to(project)
        self.assertEqual(self.status.backups()["rows"][1]["value"], "Not recorded")
        (database_root / "database.dump").write_bytes(b"private database")
        os.utime(project, None)
        self.assertEqual(self.status.backups()["state"], "ok")

    def test_database_dumps_are_excluded_from_project_zip(self):
        (self.root / "index.html").write_text("public portal")
        database_root = self.root / "backups" / "guacamole"
        database_root.mkdir(parents=True)
        (database_root / "database.dump").write_bytes(b"private database")
        self.assertEqual(project_files(self.root), [self.root / "index.html"])
        import zipfile
        with zipfile.ZipFile(create_project_backup(self.root)) as archive:
            self.assertEqual(archive.namelist(), ["index.html"])

    def test_disabled_and_missing_https_do_not_report_healthy(self):
        self.status.https_hostname = ""
        self.assertEqual(self.status.https()["value"], "Not configured")
        self.status.https_hostname = "localhost"
        with patch("overview_status.socket.create_connection", side_effect=ConnectionRefusedError):
            self.assertEqual(self.status.https()["state"], "unknown")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed for the local TLS fixture")
    def test_https_checks_live_certificate_name_trust_and_expiry(self):
        ca_root = self.root / "certs"
        ca_root.mkdir()
        certificate = ca_root / "secops-local-ca.crt"
        key = self.root / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(key), "-out", str(certificate)], check=True, capture_output=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.status.https_port = server.server_port
        reading = self.status.https()
        self.assertEqual(reading["state"], "ok")
        self.assertIn("days left", reading["value"])
        with patch("overview_status.time.time", return_value=time.time() + 61 * 86400):
            self.assertEqual(self.status.https()["value"], "Expired")
        self.status.https_hostname = "wrong.example"
        reading = self.status.https()
        self.assertEqual(reading["state"], "error")
        self.assertEqual(reading["rows"][-1]["value"], "Failed")

    def test_overview_http_contract_and_cross_site_rejection(self):
        handler = partial(PortableSecOpsHandler, directory=str(self.root))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.overview = SimpleNamespace(snapshot=Mock(return_value=dict(checkedAt="2026-12-09T00:00:00Z", cards={})))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        connection.request("GET", "/api/overview")
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        self.assertEqual(json.loads(response.read())["checkedAt"], "2026-12-09T00:00:00Z")
        connection.request("GET", "/api/overview", headers={"Sec-Fetch-Site": "cross-site"})
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        server.overview.snapshot.assert_called_once()


if __name__ == "__main__":
    unittest.main()
