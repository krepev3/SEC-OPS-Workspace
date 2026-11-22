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
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

from backup_utils import LATEST_BACKUP_NAME, create_project_backup, latest_backup_file


APP_ROOT = Path(__file__).resolve().parent
LATEST_BACKUP_PATH = f"/{LATEST_BACKUP_NAME}"
BACKUP_ACTION_PATH = "/api/portal-backup/create"
ACTION_PATHS = {
    "/api/blue-shell/disconnect": ("blue", "blue-shell-disconnect"),
    "/api/red-shell/disconnect": ("red", "red-shell-disconnect"),
    BACKUP_ACTION_PATH: (None, "portal-backup-create"),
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
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        super().end_headers()

    def send_json(self, status: HTTPStatus, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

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
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        request_path = urlsplit(self.path).path

        if request_path == "/runtime-config.js":
            self.send_runtime_config()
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

        allowed = {"/", "/index.html", "/styles.css", "/app.js"}

        if request_path not in allowed and not (
            request_path.startswith("/secops-portal-backup-") and request_path.endswith(".zip")
        ):
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        super().do_GET()

    def is_same_origin_request(self) -> bool:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin", "")
        fetch_site = self.headers.get("Sec-Fetch-Site", "")
        parsed_origin = urlsplit(origin)
        return parsed_origin.scheme == "http" and parsed_origin.netloc == host and fetch_site in {"", "same-origin"}

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        action_path = urlsplit(self.path).path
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

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0

        if not 0 < content_length <= MAX_BODY_BYTES:
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "message": "Invalid request size."})
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "Invalid JSON request."})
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
    server.runtime_config = {  # type: ignore[attr-defined]
        "guacamoleUrl": arguments.guacamole_url,
        "remoteTargetLabel": arguments.remote_target_label,
    }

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
        supervisor.shutdown()


if __name__ == "__main__":
    main()
