#!/usr/bin/env python3
"""Portable SEC//OPS web portal and locally bundled terminal supervisor."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie, CookieError
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from backup_utils import LATEST_BACKUP_NAME, create_project_backup, latest_backup_file
from overview_status import OverviewStatus
from intel_status import IntelStatus
from cve_lookup import CVELookup
from tool_links import LinkConflict, ToolLinks
from actor_activity import ActorActivity
from osint import OSINTLookup, LookupBusy, catalog as osint_catalog
from admin_auth import AdminAuth, LoginLimited, LoginRejected, AuthUnavailable, SESSION_SECONDS
from headline_search import HeadlineSearch
from integration_settings import IntegrationSettings, IntegrationConflict
from shodan_intel import ShodanClient, ShodanError
from hibp_intel import HIBPClient, HIBPError
from bec_analysis import analyze as analyze_bec
from virustotal_intel import VirusTotalClient, VirusTotalError
from honeypot_receiver import HoneypotReceiver, ReceiverError, INGEST_PATH, STATUS_PATH, CAPTURE_PATH, MAX_BODY
from honeypot_heatmap import HEATMAP_PATH, priority_heatmap
from portal_access import PAGES, PUBLIC_ASSETS, PUBLIC_READ, safe_destination
from meercata_management import MEERCATA_ADMIN_PATH, PAIR_PATH, MeercataManagement
import sqlite3


APP_ROOT = Path(__file__).resolve().parent
LATEST_BACKUP_PATH = f"/{LATEST_BACKUP_NAME}"
BACKUP_ACTION_PATH = "/api/portal-backup/create"
TOOL_LINKS_PATH = "/api/tool-links"
OSINT_PATH = "/api/osint/lookup"
HEADLINE_PATH = "/api/intelligence-search"
BEC_PATH = "/api/bec/analyze"
HIBP_PATH = "/api/bec/breach-check"
VT_PATH = "/api/virustotal/lookup"
ADMIN_ACTIONS = {"/api/admin/login": "admin-login", "/api/admin/logout": "admin-logout", "/api/admin/password": "admin-password"}
INTEGRATION_ACTIONS = {f"/api/admin/integrations/{provider}{suffix}": provider + action for provider in ('shodan', 'hibp', 'virustotal') for suffix, action in [('', '-settings'), ('/test', '-test')]}
ACTION_PATHS = {
    "/api/blue-shell/disconnect": ("blue", "blue-shell-disconnect"),
    "/api/red-shell/disconnect": ("red", "red-shell-disconnect"),
    BACKUP_ACTION_PATH: (None, "portal-backup-create"),
    TOOL_LINKS_PATH: (None, "tool-link-update"),
    OSINT_PATH: (None, "osint-lookup"),
    HEADLINE_PATH: (None, "intelligence-search"),
    BEC_PATH: (None, "bec-analyze"),
    HIBP_PATH: (None, "hibp-lookup"),
    VT_PATH: (None, "virustotal-lookup"),
    MEERCATA_ADMIN_PATH: (None, 'meercata-settings'),
    **{path: (None, header) for path, header in ADMIN_ACTIONS.items()},
    **{path: (None, header) for path, header in INTEGRATION_ACTIONS.items()},
}
MAX_BODY_BYTES = 256
BACKUP_LOCK = threading.Lock()


def detect_host_ip(bind_host: str) -> str:
    """Return the preferred IPv4 address, including WSL's virtual NIC address."""

    if bind_host not in {"0.0.0.0", "127.0.0.1", "localhost"}:
        return bind_host

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        probe.connect(("1.1.1.1", 80))
        address = probe.getsockname()[0]

        if address and not address.startswith("127."):
            return address
    except OSError:
        pass
    finally:
        probe.close()

    try:
        addresses = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        addresses = []

    return next((address for address in addresses if not address.startswith("127.")), "127.0.0.1")


def process_parent_ids() -> dict[int, list[int]]:
    children: dict[int, list[int]] = {}

    for process_root in Path("/proc").glob("[0-9]*"):
        try:
            status = (process_root / "status").read_text(encoding="utf-8")
            parent_line = next(line for line in status.splitlines() if line.startswith("PPid:"))
            parent_pid = int(parent_line.split()[1])
            pid = int(process_root.name)
        except (FileNotFoundError, PermissionError, StopIteration, ValueError):
            continue

        children.setdefault(parent_pid, []).append(pid)

    return children


def descendants(root_pid: int) -> list[int]:
    children = process_parent_ids()
    result: list[int] = []
    pending = list(children.get(root_pid, []))

    while pending:
        pid = pending.pop()
        result.append(pid)
        pending.extend(children.get(pid, []))

    return result


def process_command(pid: int) -> str:
    try:
        return (Path("/proc") / str(pid) / "comm").read_text(encoding="utf-8").strip()
    except (FileNotFoundError, PermissionError):
        return ""


class TerminalSupervisor:
    def __init__(
        self,
        bind_host: str,
        blue_port: int,
        red_port: int,
        ttyd_path: Path,
        working_directory: Path,
        base_paths: dict[str, str],
    ) -> None:
        self.bind_host = bind_host
        self.host_ip = detect_host_ip(bind_host)
        self.ports = {"blue": blue_port, "red": red_port}
        self.ttyd_path = ttyd_path
        self.working_directory = working_directory
        self.base_paths = base_paths
        self.processes: dict[str, subprocess.Popen[bytes]] = {}
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.monitor = threading.Thread(target=self._monitor, name="terminal-monitor", daemon=True)
        self.library_alias: tempfile.TemporaryDirectory[str] | None = None
        self.library_directory = self._library_directory()

    def _library_directory(self) -> Path | None:
        library_directory = APP_ROOT / "portable" / "lib"

        if not library_directory.is_dir():
            return None

        try:
            os.fsencode(library_directory).decode("ascii")
            return library_directory
        except UnicodeDecodeError:
            # libwebsockets treats LD_LIBRARY_PATH as ASCII when locating its
            # event-loop plugin, so expose non-ASCII package paths through a
            # private ASCII-only alias.
            self.library_alias = tempfile.TemporaryDirectory(prefix="secops-ttyd-", dir="/tmp")
            alias = Path(self.library_alias.name) / "lib"
            alias.symlink_to(library_directory, target_is_directory=True)
            return alias

    def _environment(self) -> dict[str, str]:
        environment = os.environ.copy()
        environment["HOME"] = str(self.working_directory)

        if self.library_directory is not None:
            current = environment.get("LD_LIBRARY_PATH", "")
            environment["LD_LIBRARY_PATH"] = str(self.library_directory) + (f":{current}" if current else "")

        return environment

    def _start_locked(self, team: str) -> subprocess.Popen[bytes]:
        command = [
            str(self.ttyd_path),
            "-i",
            self.bind_host,
            "-p",
            str(self.ports[team]),
            "-O",
            "-W",
            "-m",
            "8",
        ]

        if self.base_paths[team]:
            command.extend(["-b", self.base_paths[team]])

        command.extend([
            "-w",
            str(self.working_directory),
            "/usr/bin/bash",
            "--login",
        ])
        process = subprocess.Popen(
            command,
            cwd=self.working_directory,
            env=self._environment(),
            start_new_session=True,
        )
        time.sleep(0.2)

        if process.poll() is not None:
            raise RuntimeError(f"Unable to start the {team} terminal on port {self.ports[team]}.")

        self.processes[team] = process
        return process

    def start(self) -> None:
        try:
            with self.lock:
                self._start_locked("blue")
                self._start_locked("red")
        except Exception:
            self.shutdown()
            raise

        self.monitor.start()

    def _stop_locked(self, team: str) -> tuple[int, int]:
        process = self.processes.pop(team, None)

        if process is None:
            return 0, 0

        process_ids = descendants(process.pid)
        session_count = sum(process_command(pid) == "bash" for pid in process_ids)

        for pid in reversed(process_ids):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

        if process.poll() is None:
            process.terminate()

        deadline = time.monotonic() + 2

        while time.monotonic() < deadline:
            remaining = [pid for pid in process_ids if Path("/proc", str(pid)).exists()]

            if process.poll() is not None and not remaining:
                break

            time.sleep(0.05)

        forced = 0

        for pid in process_ids:
            if Path("/proc", str(pid)).exists():
                try:
                    os.kill(pid, signal.SIGKILL)
                    forced += 1
                except ProcessLookupError:
                    pass

        if process.poll() is None:
            process.kill()

        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass

        return session_count, forced

    def restart(self, team: str) -> tuple[int, int]:
        with self.lock:
            sessions, forced = self._stop_locked(team)
            self._start_locked(team)
            return sessions, forced

    def _monitor(self) -> None:
        while not self.stop_event.wait(1):
            with self.lock:
                for team in ("blue", "red"):
                    process = self.processes.get(team)

                    if process is not None and process.poll() is not None:
                        self.processes.pop(team, None)

                        try:
                            self._start_locked(team)
                        except RuntimeError as error:
                            print(error, file=sys.stderr, flush=True)

    def shutdown(self) -> None:
        self.stop_event.set()

        with self.lock:
            for team in tuple(self.processes):
                self._stop_locked(team)

        if self.library_alias is not None:
            self.library_alias.cleanup()
            self.library_alias = None


class PortableSecOpsHandler(SimpleHTTPRequestHandler):
    server_version = "SECOPS-Portable/1.0"

    @property
    def supervisor(self) -> TerminalSupervisor:
        return self.server.supervisor  # type: ignore[attr-defined]

    def end_headers(self) -> None:
        if not any(line.lower().startswith(b'cache-control:') for line in self._headers_buffer):
            self.send_header('Cache-Control', 'no-store')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        super().end_headers()

    def send_json(self, status: HTTPStatus, payload: dict[str, object], cookie: str | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)

    def request_scheme(self) -> str:
        forwarded = self.headers.get("X-Forwarded-Proto", "")
        return "https" if self.client_address[0] in {"127.0.0.1", "::1"} and forwarded == "https" else "http"

    def admin_token(self) -> str:
        try:
            cookies = SimpleCookie(); cookies.load(self.headers.get("Cookie", ""))
            name = "__Host-secops-admin" if self.request_scheme() == "https" else "secops-admin-local"
            return cookies[name].value if name in cookies else ""
        except CookieError:
            return ""

    def admin_session(self):
        auth = getattr(self.server, "admin_auth", None)
        return auth.session(self.admin_token()) if auth else None

    def admin_cookie(self, token="") -> str:
        secure = self.request_scheme() == "https"
        name = "__Host-secops-admin" if secure else "secops-admin-local"
        return f"{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS if token else 0}" + ("; Secure" if secure else "")

    def send_maintenance_page(self):
        name = "maintenance.html" if self.admin_session() else "admin-login.html"
        try:
            body = (Path(self.directory) / name).read_bytes()
        except OSError:
            self.send_error(HTTPStatus.SERVICE_UNAVAILABLE); return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def login_destination(self):
        try:
            parameters = parse_qs(urlsplit(self.path).query, max_num_fields=8)
            values = parameters.get('next', [])
            return safe_destination(values[0]) if len(values) == 1 else '/'
        except ValueError:
            return '/'

    def redirect_to(self, target):
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header('Location', target)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def require_portal_session(self, path):
        if path in PUBLIC_READ or self.admin_session(): return True
        if path.startswith('/api/'):
            self.close_connection = True
            self.send_json(HTTPStatus.UNAUTHORIZED, {'message': 'Sign in to SEC//OPS to continue.', 'signInUrl': '/login.html'})
        elif path in PAGES or path.startswith('/secops-portal-backup-') or path.endswith(('.js', '.css')):
            target = safe_destination(self.path)
            self.redirect_to('/login.html?next=' + quote(target, safe=''))
        else:
            self.send_error(HTTPStatus.NOT_FOUND)
        return False

    def send_login_page(self):
        if self.admin_session():
            self.redirect_to(self.login_destination()); return
        try:
            body = (Path(self.directory) / 'login.html').read_bytes()
        except OSError:
            self.send_error(HTTPStatus.SERVICE_UNAVAILABLE, 'Sign-in is unavailable.'); return
        self.send_response(HTTPStatus.OK)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)

    def send_runtime_config(self) -> None:
        config = {
            "bluePort": self.supervisor.ports["blue"],
            "redPort": self.supervisor.ports["red"],
            "wslIp": self.supervisor.host_ip,
        }
        config.update(self.server.runtime_config)  # type: ignore[attr-defined]

        for team in ("blue", "red"):
            base_path = self.supervisor.base_paths[team]

            if base_path:
                config[f"{team}Endpoint"] = f"{base_path}/"
        body = (
            "\"use strict\";\nwindow.SECOPS_RUNTIME = Object.freeze("
            + json.dumps(config, separators=(",", ":"))
            + ");\n"
        ).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/javascript; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        request_path = urlsplit(self.path).path
        if request_path == '/api/auth/check':
            self.send_response(HTTPStatus.NO_CONTENT if self.admin_session() else HTTPStatus.UNAUTHORIZED)
            self.send_header('Content-Length', '0'); self.end_headers(); return
        if not self.require_portal_session(request_path): return
        if request_path == '/login.html':
            self.send_login_page(); return
        if request_path == MEERCATA_ADMIN_PATH:
            if self.headers.get('Sec-Fetch-Site', '') not in {'', 'same-origin', 'none'}:
                self.send_json(HTTPStatus.FORBIDDEN, {'message': 'Open API management from this portal.'}); return
            try:
                if urlsplit(self.path).query: raise ReceiverError(400, 'This management endpoint does not accept query parameters.')
                self.send_json(HTTPStatus.OK, self.server.meercata_admin.snapshot())
            except (BrokenPipeError, ConnectionResetError):
                pass
            except ReceiverError as error:
                self.send_json(HTTPStatus(error.status), {'message': str(error)})
            except (OSError, sqlite3.Error, AttributeError, ValueError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'message': 'Meercata API settings are unavailable.'})
            return
        if request_path in {INGEST_PATH, STATUS_PATH, HEATMAP_PATH, CAPTURE_PATH}:
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use the Honeypot workspace from this portal."}); return
            if not self.admin_session():
                self.send_json(HTTPStatus.UNAUTHORIZED, {"message": "Administrator sign-in required to view sensor events."}); return
            try:
                if request_path == CAPTURE_PATH:
                    if self.path != CAPTURE_PATH:
                        raise ReceiverError(400, 'Capture reports have no query filters.')
                    self.send_json(HTTPStatus.OK, self.server.honeypot.capture_snapshot())
                    return
                try:
                    parameters = parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=10)
                except ValueError:
                    raise ReceiverError(400, "Too many event filters.") from None
                allowed = {'sensor', 'window', 'priority', 'bucket', 'before', 'limit', 'anchor'} if request_path == HEATMAP_PATH else {'sensor', 'kind', 'priority', 'before', 'limit'}
                if set(parameters) - allowed or any(len(v) != 1 for v in parameters.values()):
                    raise ReceiverError(400, "Invalid event filters.")
                filters = {k: v[0] for k, v in parameters.items()}
                payload = priority_heatmap(self.server.honeypot, **filters) if request_path == HEATMAP_PATH else self.server.honeypot.snapshot(**filters)
                if request_path != HEATMAP_PATH:
                    management = getattr(self.server, 'meercata_admin', None)
                    payload['connection'] = management.connection() if management is not None else None
                if request_path == STATUS_PATH: payload.pop('events')
                self.send_json(HTTPStatus.OK, payload)
            except ReceiverError as error:
                self.send_json(HTTPStatus(error.status), {"message": str(error)})
            except (OSError, sqlite3.Error, ValueError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Receiver storage is unavailable."})
            return
        if request_path == "/maintenance.html":
            self.send_maintenance_page(); return
        if request_path in {"/api/admin/session", "/api/admin/tools", "/api/admin/integrations"}:
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use maintenance from the portal."}); return
            session = self.admin_session()
            if request_path == "/api/admin/session":
                auth = getattr(self.server, "admin_auth", None)
                self.send_json(HTTPStatus.OK, {"authenticated": bool(session), "configured": bool(auth and auth.configured()), "expiresAt": session['expiresAt'] if session else None}); return
            if not session:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"message": "Administrator sign-in required."}); return
            if request_path == "/api/admin/integrations":
                try:
                    self.send_json(HTTPStatus.OK, self.server.integrations.snapshot())
                except OSError:
                    self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Integration settings are unavailable."})
                return
            try:
                raw = (Path(self.directory) / "catalog.js").read_text()
                catalogue, _ = json.JSONDecoder().raw_decode(raw.split("window.SECOPS_CATALOG = Object.freeze(", 1)[1].lstrip())
                payload = {**catalogue, **self.server.tool_links.snapshot()}
            except (OSError, ValueError, IndexError, UnicodeDecodeError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Tool settings are unavailable."}); return
            self.send_json(HTTPStatus.OK, payload); return

        if request_path == "/runtime-config.js":
            self.send_runtime_config()
            return

        if request_path == TOOL_LINKS_PATH:
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use tool links from the portal."})
                return
            try:
                payload = self.server.tool_links.snapshot()  # type: ignore[attr-defined]
            except (OSError, ValueError, UnicodeDecodeError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Saved tool links are unavailable. Try again shortly."})
                return
            self.send_json(HTTPStatus.OK, payload)
            return

        if request_path == "/api/virustotal/status":
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use indicator lookup from the portal."}); return
            client = getattr(self.server, 'virustotal', None)
            self.send_json(HTTPStatus.OK, {'configured': bool(client and client.configured())}); return

        if request_path == "/api/bec/status":
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use BEC analysis from the portal."}); return
            client = getattr(self.server, 'hibp', None)
            self.send_json(HTTPStatus.OK, {'hibpConfigured': bool(client and client.configured())}); return

        if request_path == "/api/osint/sources":
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use OSINT from the portal."})
                return
            shodan = getattr(self.server, "shodan", None)
            self.send_json(HTTPStatus.OK, osint_catalog(bool(shodan and shodan.configured())))
            return

        if request_path in {"/api/overview", "/api/intelligence", "/api/intelligence-trends", "/api/cve-lookup", "/api/threat-intelligence", "/api/ransomware-intelligence", "/api/threat-actor-activity"}:
            if self.headers.get("Sec-Fetch-Site", "") not in {"", "same-origin", "none"}:
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use this status view from the portal."})
                return
            if request_path in {"/api/intelligence", "/api/intelligence-trends", "/api/cve-lookup", "/api/threat-intelligence", "/api/ransomware-intelligence", "/api/threat-actor-activity"}:
                parameters = parse_qs(urlsplit(self.path).query)
                try:
                    force = parameters.get("refresh", [""])[0] == "1"
                    if request_path == "/api/threat-actor-activity":
                        payload = self.server.actor_activity.snapshot(parameters.get('days', ['30'])[0], parameters.get('measure', ['claims'])[0])  # type: ignore[attr-defined]
                    elif request_path == "/api/ransomware-intelligence":
                        threat = self.server.intelligence.threat  # type: ignore[attr-defined]
                        threat.ransomware.tick(force)
                        _, reporting = threat.tick(False)
                        payload = threat.ransomware.snapshot(False)
                        payload['daily'] = threat.daily.snapshot()
                        payload['newsFetchedAt'] = reporting.get('fetchedAt')
                        payload['newsReports'] = [{key: row.get(key) for key in ('title', 'url', 'source', 'published', 'ransomwareIds', 'cves', 'products')}
                                                  for row in reporting.get('data', {}).get('stories', []) if row.get('ransomwareIds')]
                    elif request_path == "/api/threat-intelligence":
                        payload = self.server.intelligence.threat.snapshot(parameters.get("actor", [None])[0], force)  # type: ignore[attr-defined]
                    elif request_path == "/api/cve-lookup":
                        payload = self.server.cve_lookup.snapshot(parameters.get("cve", [""])[0], force)  # type: ignore[attr-defined]
                    elif request_path == "/api/intelligence-trends":
                        payload = self.server.intelligence.trends.snapshot(parameters.get("year", [None])[0], force)  # type: ignore[attr-defined]
                    else:
                        payload = self.server.intelligence.snapshot(parameters.get("month", [None])[0], force)  # type: ignore[attr-defined]
                except ValueError as error:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
                    return
                self.send_json(HTTPStatus.OK, payload)
            else:
                self.send_json(HTTPStatus.OK, self.server.overview.snapshot())  # type: ignore[attr-defined]
            return

        if request_path == LATEST_BACKUP_PATH:
            latest = latest_backup_file(APP_ROOT)

            if latest is None:
                self.send_error(HTTPStatus.NOT_FOUND, "No portal backup is available.")
                return

            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", latest.name)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        allowed = {
            "/", "/index.html", "/tools.html", "/workspaces.html", "/vulnerability-intelligence.html",
            "/monthly-intelligence.html",
            "/threat-intelligence.html",
            "/styles.css", "/portal.css", "/app.js", "/catalog.js", "/tools.js", "/workspaces.js",
            "/overview.js", "/intel.js", "/intel-trends.js", "/cve-lookup.js",
            "/threat-intel.js",
            "/ransomware-intel.js",
            "/actor-activity.js",
            "/osint.html",
            "/osint.js",
            "/osint.css",
            "/maintenance.js",
            "/maintenance.css",
            "/admin-login.js",
            "/headline-search.js",
            "/headline-search.css",
            "/bec-analysis.html", "/bec-analysis.js", "/bec-analysis.css",
            "/indicator-lookup.js", "/indicator-lookup.css",
            "/honeypot.html", "/honeypot.css", "/honeypot.js",
            "/honeypot-heatmap.js", "/honeypot-heatmap.css",
            '/meercata-admin.js', '/meercata-admin.css',
        }
        allowed.update(PUBLIC_ASSETS)

        if request_path not in allowed and not (
            request_path.startswith("/secops-portal-backup-") and request_path.endswith(".zip")
        ):
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        if self.command == 'HEAD': super().do_HEAD()
        else: super().do_GET()

    def is_same_origin_request(self) -> bool:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin", "")
        fetch_site = self.headers.get("Sec-Fetch-Site", "")
        try:
            parsed_origin = urlsplit(origin)
        except ValueError:
            return False
        scheme = "http"
        # The local Nginx gateway terminates TLS before proxying to this HTTP server.
        forwarded = self.headers.get("X-Forwarded-Proto", "")
        if self.client_address[0] in {"127.0.0.1", "::1"} and forwarded in {"http", "https"}:
            scheme = forwarded
        return parsed_origin.scheme == scheme and parsed_origin.netloc == host and fetch_site in {"", "same-origin"}

    def receive_pairing_probe(self):
        self.close_connection = True
        if self.request_scheme() != 'https':
            self.send_json(HTTPStatus.FORBIDDEN, {'message':'HTTPS required.'})
            return
        receiver = self.server.honeypot
        if not receiver.slots.acquire(blocking=False):
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {'message':'Receiver busy.'})
            return
        try:
            lengths = self.headers.get_all('Content-Length', [])
            if (self.path != PAIR_PATH or self.headers.get_all('Transfer-Encoding')
                    or self.headers.get_all('Content-Encoding')
                    or len(self.headers.get_all('Authorization', [])) != 1
                    or self.headers.get_content_type() != 'application/json'
                    or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                    or len(lengths[0]) > 4 or not 0 < int(lengths[0]) <= 512):
                raise ReceiverError(400, 'Invalid pairing request.')
            self.connection.settimeout(5)
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                raise ReceiverError(400, 'Incomplete pairing request.')
            from honeypot_receiver import decode_body
            result = self.server.meercata_admin.probe(self.headers['Authorization'], decode_body(raw))
            self.send_json(HTTPStatus.OK, result)
        except ReceiverError as exc:
            self.send_json(HTTPStatus(exc.status), {'message':str(exc)})
        except (ValueError, RecursionError):
            self.send_json(HTTPStatus.BAD_REQUEST, {'message':'Invalid pairing request.'})
        except (OSError, AttributeError):
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'message':'Pairing is unavailable.'})
        finally:
            receiver.slots.release()

    def receive_honeypot_event(self, *, capture=False):
        self.close_connection = True
        receiver = self.server.honeypot
        if self.request_scheme() != 'https':
            self.send_json(HTTPStatus.FORBIDDEN, {'message': 'Verified HTTPS is required for sensor delivery.'}); return
        if not receiver.slots.acquire(blocking=False):
            self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {'message': 'Receiver is busy; retry delivery.'}); return
        old_timeout = self.connection.gettimeout()
        try:
            if (urlsplit(self.path).query or self.headers.get_all('Transfer-Encoding')
                    or self.headers.get_all('Content-Encoding')
                    or len(self.headers.get_all('Authorization', [])) != 1
                    or len(self.headers.get_all('Idempotency-Key', [])) != (0 if capture else 1)
                    or (capture and self.path != CAPTURE_PATH)):
                raise ReceiverError(400, 'Unsupported request framing or headers.')
            receiver.authenticate(self.headers.get('Authorization'))
            lengths = self.headers.get_all('Content-Length', [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
                raise ReceiverError(411, 'A single content length is required.')
            length = int(lengths[0])
            if not 0 < length <= (1024 if capture else MAX_BODY):
                raise ReceiverError(413, 'Event exceeds the receiver limit.')
            if self.headers.get_content_type() != 'application/json':
                raise ReceiverError(415, 'JSON content is required.')
            self.connection.settimeout(5)
            body = self.rfile.read(length)
            if len(body) != length:
                raise ReceiverError(400, 'Incomplete event body.')
            if capture:
                result = receiver.accept_capture(body, self.headers.get('Authorization'))
                self.send_json(HTTPStatus.OK, result)
                return
            result = receiver.accept(body, self.headers.get('Authorization'), self.headers.get('Idempotency-Key'))
            management = getattr(self.server, 'meercata_admin', None)
            if management is not None:
                try: management.remember_token(self.headers.get('Authorization'))
                except (OSError, ReceiverError):
                    pass  # Display-copy storage must never turn a committed delivery into a failure.
            self.send_json(HTTPStatus.OK, result)
        except ReceiverError as error:
            self.send_json(HTTPStatus(error.status), {'message': str(error)})
        except (OSError, sqlite3.Error, ValueError, RecursionError):
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'message': 'Receiver could not durably accept this event; retry delivery.'})
        finally:
            self.connection.settimeout(old_timeout)
            receiver.slots.release()

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        action_path = urlsplit(self.path).path
        if action_path == PAIR_PATH:
            self.receive_pairing_probe()
            return
        if action_path in {INGEST_PATH, CAPTURE_PATH}:
            self.receive_honeypot_event(capture=action_path == CAPTURE_PATH)
            return
        action = ACTION_PATHS.get(action_path)

        if action is None:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Action not found."})
            return

        team, expected_header = action

        if not self.is_same_origin_request():
            self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Same-origin request required."})
            return

        if self.headers.get("X-SECOPS-Action") != expected_header:
            self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Invalid action header."})
            return

        if self.headers.get_content_type() != "application/json":
            self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"ok": False, "message": "JSON request required."})
            return

        if action_path not in {'/api/admin/login', '/api/admin/logout'} and not self.admin_session():
            self.close_connection = True
            self.send_json(HTTPStatus.UNAUTHORIZED, {'message': 'Sign in to SEC//OPS to continue.', 'signInUrl': '/login.html'})
            return

        if (action_path == TOOL_LINKS_PATH or action_path in INTEGRATION_ACTIONS) and not self.admin_session():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "Administrator sign-in required to update settings."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0

        maximum = 3 * 1024 * 1024 if action_path == BEC_PATH else 16384 if action_path == VT_PATH else 1024 if action_path == HIBP_PATH else 65536 if action_path == TOOL_LINKS_PATH else 8192 if action_path == OSINT_PATH else 4096 if action_path in ADMIN_ACTIONS or action_path == MEERCATA_ADMIN_PATH else 2048 if action_path == HEADLINE_PATH else 1024 if action_path in INTEGRATION_ACTIONS else MAX_BODY_BYTES
        if not 0 < content_length <= maximum:
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "message": "Invalid request size."})
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid JSON request."})
            return

        if action_path == MEERCATA_ADMIN_PATH:
            if self.request_scheme() != 'https' and not (self.client_address[0] in {'127.0.0.1', '::1'} and urlsplit('//'+self.headers.get('Host', '')).hostname in {'127.0.0.1', '::1', 'localhost'}):
                self.send_json(HTTPStatus.FORBIDDEN, {'message': 'Use HTTPS for Meercata API management.'}); return
            try:
                self.send_json(HTTPStatus.OK, self.server.meercata_admin.update(payload))
            except (BrokenPipeError, ConnectionResetError):
                pass
            except ReceiverError as error:
                self.send_json(HTTPStatus(error.status), {'message': str(error)})
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {'message': str(error)})
            except (OSError, sqlite3.Error, AttributeError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'message': 'Meercata API settings could not be saved. Reload settings before trying again.'})
            return

        if action_path == VT_PATH:
            try:
                self.send_json(HTTPStatus.OK, self.server.virustotal.lookup(payload))
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
            except VirusTotalError as error:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS if error.state == 'rate-limited' else HTTPStatus.SERVICE_UNAVAILABLE, {"message": str(error), "state": error.state, "retryAfter": error.retry_after})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except OSError:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "VirusTotal settings are unavailable."})
            return

        if action_path in {BEC_PATH, HIBP_PATH}:
            try:
                if action_path == BEC_PATH:
                    result = analyze_bec(payload)
                else:
                    if not isinstance(payload, dict) or set(payload) != {'email'}:
                        raise ValueError('Provide one email address to check with HIBP.')
                    result = self.server.hibp.lookup(payload['email'])
                self.send_json(HTTPStatus.OK, result)
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
            except HIBPError as error:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS if error.state == 'rate-limited' else HTTPStatus.SERVICE_UNAVAILABLE, {"message": str(error), "state": error.state, "retryAfter": error.retry_after})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except OSError:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "The requested analysis could not be completed."})
            return

        if action_path == HEADLINE_PATH:
            try:
                if not isinstance(payload, dict) or not {'query'} <= payload.keys() <= {'query', 'refresh'}:
                    raise ValueError("Provide a headline or keyword to search.")
                result = self.server.headline_search.snapshot(payload['query'], payload.get('refresh', False))
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)}); return
            try:
                self.send_json(HTTPStatus.OK, result)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if action_path in INTEGRATION_ACTIONS:
            if self.request_scheme() != "https" and not (self.client_address[0] in {"127.0.0.1", "::1"} and urlsplit("//"+self.headers.get("Host", "")).hostname in {"127.0.0.1", "::1", "localhost"}):
                self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use HTTPS for integration settings."}); return
            try:
                provider = action_path.split('/')[4]
                if action_path.endswith('/test'):
                    if payload != {}: raise ValueError("Invalid connection test request.")
                    result = getattr(self.server, provider).test_connection()
                else:
                    result = self.server.integrations.update(provider, payload)
                self.send_json(HTTPStatus.OK, result)
            except IntegrationConflict as error:
                self.send_json(HTTPStatus.CONFLICT, {"message": str(error)})
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
            except (ShodanError, HIBPError, VirusTotalError) as error:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS if error.state == 'rate-limited' else HTTPStatus.SERVICE_UNAVAILABLE, {"message": str(error), "state": error.state, "retryAfter": getattr(error, 'retry_after', None)})
            except OSError:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Integration settings are unavailable. Check the protected credential file on the portal host."})
            return

        if action_path in ADMIN_ACTIONS:
            auth = getattr(self.server, "admin_auth", None)
            if not auth:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Administrator sign-in unavailable."}); return
            try:
                if action_path == "/api/admin/logout":
                    if payload != {}: raise ValueError("Invalid logout request.")
                    auth.logout(self.admin_token()); self.send_json(HTTPStatus.OK, {"ok": True}, self.admin_cookie()); return
                if self.request_scheme() != "https" and not (self.client_address[0] in {"127.0.0.1", "::1"} and urlsplit("//"+self.headers.get("Host", "")).hostname in {"127.0.0.1", "::1", "localhost"}):
                    self.send_json(HTTPStatus.FORBIDDEN, {"message": "Use HTTPS for administrator sign-in."}); return
                if action_path == "/api/admin/login":
                    if not isinstance(payload, dict) or set(payload) != {"password"}: raise ValueError("Enter the administrator password.")
                    auth.logout(self.admin_token())
                    token, expires = auth.login(payload['password'], self.client_address[0])
                else:
                    if not self.admin_session():
                        self.send_json(HTTPStatus.UNAUTHORIZED, {"message": "Administrator sign-in required."}); return
                    if not isinstance(payload, dict) or set(payload) != {"currentPassword", "newPassword"}: raise ValueError("Provide the current and new passwords.")
                    token, expires = auth.change_password(self.admin_token(), payload['currentPassword'], payload['newPassword'], self.client_address[0])
                self.send_json(HTTPStatus.OK, {"ok": True, "expiresAt": expires}, self.admin_cookie(token))
            except LoginLimited as error:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"message": str(error)})
            except LoginRejected as error:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"message": str(error)})
            except (ValueError, TypeError) as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
            except (AuthUnavailable, OSError) as error:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"message": "Administrator configuration is unavailable. Configure access locally on the portal host."})
            return

        if action_path == OSINT_PATH:
            try:
                result = self.server.osint.lookup(payload)  # type: ignore[attr-defined]
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"message": str(error)})
                return
            except LookupBusy as error:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"message": str(error)})
                return
            try:
                self.send_json(HTTPStatus.OK, result)
            except (BrokenPipeError, ConnectionResetError):
                pass  # Clearing a pending lookup can close its browser connection.
            return

        if action_path == TOOL_LINKS_PATH:
            try:
                result = self.server.tool_links.update(payload)  # type: ignore[attr-defined]
            except LinkConflict as error:
                self.send_json(HTTPStatus.CONFLICT, {"ok": False, "message": str(error)})
                return
            except ValueError as error:
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(error)})
                return
            except OSError:
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "message": "The tool URL could not be saved. Try again shortly."})
                return
            self.send_json(HTTPStatus.OK, result)
            return

        expected_payload = {"action": "create"} if action_path == BACKUP_ACTION_PATH else {"action": "disconnect"}

        if payload != expected_payload:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid action payload."})
            return

        if action_path == BACKUP_ACTION_PATH:
            if not BACKUP_LOCK.acquire(blocking=False):
                self.send_json(HTTPStatus.CONFLICT, {"ok": False, "message": "A backup is already in progress."})
                return

            try:
                backup = create_project_backup(APP_ROOT)
            except (OSError, RuntimeError, ValueError):
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "message": "Unable to create the portal backup."})
                return
            finally:
                BACKUP_LOCK.release()

            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "filename": backup.name,
                    "downloadUrl": f"/{quote(backup.name)}",
                    "message": "Fresh project backup created.",
                },
            )
            return

        try:
            disconnected, forced = self.supervisor.restart(team)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "message": f"{team.title()} shell control is unavailable."})
            return

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "disconnected": disconnected,
                "forced": forced,
                "restarted": True,
                "message": f"{team.title()} terminal sessions disconnected and workspace recycled.",
            },
        )


def find_ttyd(explicit_path: str | None) -> Path:
    candidates = [
        Path(explicit_path).expanduser() if explicit_path else None,
        APP_ROOT / "portable" / "bin" / "ttyd",
        Path(system_path) if (system_path := shutil.which("ttyd")) else None,
    ]

    for candidate in candidates:
        if candidate is not None and candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate.resolve()

    raise FileNotFoundError("No usable ttyd executable was found in the portable package or system PATH.")


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the portable SEC//OPS portal with two local terminal workspaces.")
    parser.add_argument("--host", default="127.0.0.1", help="Interface address for the portal and terminal services.")
    parser.add_argument("--port", type=int, default=8080, help="Portal HTTP port (default: 8080).")
    parser.add_argument("--blue-port", type=int, default=7681, help="Blue terminal port (default: 7681).")
    parser.add_argument("--red-port", type=int, default=7682, help="Red terminal port (default: 7682).")
    parser.add_argument("--blue-base-path", default="", help="Reverse-proxy base path for the blue terminal.")
    parser.add_argument("--red-base-path", default="", help="Reverse-proxy base path for the red terminal.")
    parser.add_argument("--guacamole-url", default="", help="Default Guacamole gateway URL for the embedded workspace.")
    parser.add_argument("--remote-target-label", default="", help="Optional default label for a Guacamole connection.")
    parser.add_argument("--https-hostname", default="secops.local", help="Hostname to verify on the local HTTPS gateway; empty disables the check.")
    parser.add_argument("--https-port", type=int, default=443, help="Local HTTPS gateway port to monitor (default: 443).")
    parser.add_argument("--workdir", default=str(Path.home()), help="Initial directory for terminal sessions.")
    parser.add_argument("--ttyd", help="Optional path to a ttyd executable.")
    return parser.parse_args()


def main() -> None:
    arguments = parse_arguments()
    working_directory = Path(arguments.workdir).expanduser().resolve()
    base_paths = {
        "blue": arguments.blue_base_path.rstrip("/"),
        "red": arguments.red_base_path.rstrip("/"),
    }

    for team, base_path in base_paths.items():
        if base_path and (not base_path.startswith("/") or len(base_path) > 127):
            raise SystemExit(f"Invalid {team} terminal base path: {base_path}")

    if not working_directory.is_dir():
        raise SystemExit(f"Terminal working directory does not exist: {working_directory}")

    try:
        ttyd_path = find_ttyd(arguments.ttyd)
    except FileNotFoundError as error:
        raise SystemExit(str(error)) from error

    supervisor = TerminalSupervisor(
        arguments.host,
        arguments.blue_port,
        arguments.red_port,
        ttyd_path,
        working_directory,
        base_paths,
    )
    supervisor.start()
    handler = lambda *args, **kwargs: PortableSecOpsHandler(*args, directory=str(APP_ROOT), **kwargs)

    try:
        server = ThreadingHTTPServer((arguments.host, arguments.port), handler)
    except Exception:
        supervisor.shutdown()
        raise

    server.supervisor = supervisor  # type: ignore[attr-defined]
    server.overview = OverviewStatus(APP_ROOT, supervisor, arguments.https_hostname, arguments.https_port)  # type: ignore[attr-defined]
    server.intelligence = IntelStatus(APP_ROOT)  # type: ignore[attr-defined]
    server.actor_activity = ActorActivity(server.intelligence)  # type: ignore[attr-defined]
    server.integrations = IntegrationSettings(APP_ROOT)
    server.shodan = ShodanClient(server.integrations)
    server.hibp = HIBPClient(server.integrations)
    server.virustotal = VirusTotalClient(server.integrations)
    server.osint = OSINTLookup(server.shodan)  # type: ignore[attr-defined]
    server.admin_auth = AdminAuth(APP_ROOT)  # type: ignore[attr-defined]
    server.honeypot = HoneypotReceiver()
    server.meercata_admin = MeercataManagement(server.honeypot, arguments.https_hostname, arguments.https_port)
    server.headline_search = HeadlineSearch(server.intelligence)  # type: ignore[attr-defined]
    server.cve_lookup = CVELookup(APP_ROOT, server.intelligence)  # type: ignore[attr-defined]
    server.tool_links = ToolLinks(APP_ROOT)  # type: ignore[attr-defined]
    server.runtime_config = {  # type: ignore[attr-defined]
        "guacamoleUrl": arguments.guacamole_url,
        "remoteTargetLabel": arguments.remote_target_label,
    }
    server.intelligence.start()  # type: ignore[attr-defined]

    def stop_server(_signal_number: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, stop_server)
    signal.signal(signal.SIGTERM, stop_server)
    print(f"SEC//OPS portable portal: http://{arguments.host}:{arguments.port}", flush=True)
    print(f"Blue CLI: {arguments.host}:{arguments.blue_port} | Red CLI: {arguments.host}:{arguments.red_port}", flush=True)

    try:
        server.serve_forever()
    finally:
        server.server_close()
        server.cve_lookup.stop()  # type: ignore[attr-defined]
        server.intelligence.stop()  # type: ignore[attr-defined]
        supervisor.shutdown()


if __name__ == "__main__":
    main()
