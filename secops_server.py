#!/usr/bin/env python3
"""SEC//OPS portal with guarded terminal controls and project backup creation."""

from __future__ import annotations

import json
import os
import signal
import socket
import threading
import time
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

from backup_utils import LATEST_BACKUP_NAME, create_project_backup, latest_backup_file


HOST = "172.16.5.5"
PORT = 80
WEB_ROOT = Path(__file__).resolve().parent
RED_CGROUP_PROCS = Path("/sys/fs/cgroup/system.slice/ttyd-redsuts.service/cgroup.procs")
RED_SHELL_EXECUTABLE = "/usr/bin/bash"
RED_TTYD_EXECUTABLE = "/usr/bin/ttyd"
RED_SHELL_COMMAND = b"/usr/bin/bash"
RED_ACTION_PATH = "/api/red-shell/disconnect"
BLUE_ACTION_PATH = "/api/blue-shell/disconnect"
BACKUP_ACTION_PATH = "/api/portal-backup/create"
ACTION_HEADERS = {
    RED_ACTION_PATH: "red-shell-disconnect",
    BLUE_ACTION_PATH: "blue-shell-disconnect",
    BACKUP_ACTION_PATH: "portal-backup-create",
}
CONTROL_SOCKET = "/run/secops-shell-control/control.sock"
MAX_BODY_BYTES = 256
DISCONNECT_LOCK = threading.Lock()
BACKUP_LOCK = threading.Lock()
LATEST_BACKUP_PATH = f"/{LATEST_BACKUP_NAME}"


def is_target_red_shell(pid: int) -> bool:
    """Return True only for a Red bash process owned by this service user."""

    process_root = Path("/proc") / str(pid)

    try:
        if process_root.stat().st_uid != os.getuid():
            return False

        executable = os.path.realpath(process_root / "exe")
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return False

    return executable == RED_SHELL_EXECUTABLE


def target_red_shell_processes() -> list[int]:
    """Find bash processes only inside ttyd-redsuts.service's cgroup."""

    process_ids = RED_CGROUP_PROCS.read_text(encoding="ascii").split()
    return [pid for value in process_ids if (pid := int(value)) > 1 and is_target_red_shell(pid)]


def is_target_red_ttyd(pid: int) -> bool:
    """Return True only for the ttyd process that owns the Red CLI workspace."""

    process_root = Path("/proc") / str(pid)

    try:
        if process_root.stat().st_uid != os.getuid():
            return False

        executable = os.path.realpath(process_root / "exe")
        arguments = (process_root / "cmdline").read_bytes().split(b"\0")
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return False

    return (
        executable == RED_TTYD_EXECUTABLE
        and b"-p" in arguments
        and b"7682" in arguments
        and RED_SHELL_COMMAND in arguments
    )


def target_red_ttyd_process() -> int | None:
    """Find the Red ttyd main process inside its dedicated service cgroup."""

    process_ids = RED_CGROUP_PROCS.read_text(encoding="ascii").split()

    for value in process_ids:
        pid = int(value)

        if pid > 1 and is_target_red_ttyd(pid):
            return pid

    return None


def disconnect_red_shell_sessions() -> tuple[int, int, bool]:
    """Terminate Red bash sessions and recycle ttyd to drop existing WebSockets."""

    ttyd_pid = target_red_ttyd_process()
    targets = target_red_shell_processes()

    for pid in targets:
        if is_target_red_shell(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    deadline = time.monotonic() + 1.5
    remaining = targets

    while remaining and time.monotonic() < deadline:
        time.sleep(0.05)
        remaining = [pid for pid in remaining if is_target_red_shell(pid)]

    forced = 0

    for pid in remaining:
        if is_target_red_shell(pid):
            try:
                os.kill(pid, signal.SIGKILL)
                forced += 1
            except ProcessLookupError:
                pass

    restarted = False

    if ttyd_pid is not None and is_target_red_ttyd(ttyd_pid):
        try:
            os.kill(ttyd_pid, signal.SIGKILL)
            restarted = True
        except ProcessLookupError:
            pass

    return len(targets), forced, restarted


def disconnect_blue_terminal_sessions() -> dict[str, object]:
    """Ask the root-owned fixed-purpose helper to recycle the Blue ttyd service."""

    request = json.dumps({"action": "restart-blue"}, separators=(",", ":")).encode("utf-8") + b"\n"

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(15)
        connection.connect(CONTROL_SOCKET)
        connection.sendall(request)

        response = bytearray()

        while len(response) <= 4096:
            chunk = connection.recv(4096 - len(response))

            if not chunk:
                break

            response.extend(chunk)

            if b"\n" in chunk:
                break

    if not response:
        raise OSError("Blue shell helper returned no response.")

    return json.loads(response.split(b"\n", 1)[0])


class SecOpsRequestHandler(SimpleHTTPRequestHandler):
    server_version = "SECOPS/1.0"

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

    def is_same_origin_request(self) -> bool:
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin", "")
        fetch_site = self.headers.get("Sec-Fetch-Site", "")
        host_name = host.partition(":")[0]

        if host_name != HOST or origin != f"http://{host}":
            return False

        return fetch_site in {"", "same-origin"}

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        if urlsplit(self.path).path == LATEST_BACKUP_PATH:
            latest = latest_backup_file(WEB_ROOT)

            if latest is None:
                self.send_error(HTTPStatus.NOT_FOUND, "No portal backup is available.")
                return

            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", quote(latest.name))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler API
        action_path = urlsplit(self.path).path
        expected_action_header = ACTION_HEADERS.get(action_path)

        if expected_action_header is None:
            self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "Action not found."})
            return

        if not self.is_same_origin_request():
            self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "Same-origin request required."})
            return

        if self.headers.get("X-SECOPS-Action") != expected_action_header:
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

        action_lock = BACKUP_LOCK if action_path == BACKUP_ACTION_PATH else DISCONNECT_LOCK

        if not action_lock.acquire(blocking=False):
            operation = "backup" if action_path == BACKUP_ACTION_PATH else "disconnect"
            self.send_json(HTTPStatus.CONFLICT, {"ok": False, "message": f"A {operation} is already in progress."})
            return

        try:
            if action_path == BACKUP_ACTION_PATH:
                backup = create_project_backup(WEB_ROOT)
                result = {
                    "ok": True,
                    "filename": backup.name,
                    "downloadUrl": f"/{quote(backup.name)}",
                    "message": "Fresh project backup created.",
                }
            elif action_path == RED_ACTION_PATH:
                disconnected, forced, restarted = disconnect_red_shell_sessions()
                result = {
                    "ok": True,
                    "disconnected": disconnected,
                    "forced": forced,
                    "restarted": restarted,
                    "message": "Red terminal sessions disconnected and workspace recycled.",
                }
            else:
                result = disconnect_blue_terminal_sessions()
        except (FileNotFoundError, PermissionError, OSError, RuntimeError, ValueError, json.JSONDecodeError):
            if action_path == BACKUP_ACTION_PATH:
                message = "Unable to create the portal backup."
            else:
                team_name = "Red" if action_path == RED_ACTION_PATH else "Blue"
                message = f"{team_name} shell control is unavailable."

            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "message": message})
            return
        finally:
            action_lock.release()

        if not result.get("ok"):
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, result)
            return

        self.send_json(HTTPStatus.OK, result)


def main() -> None:
    handler = lambda *args, **kwargs: SecOpsRequestHandler(*args, directory=str(WEB_ROOT), **kwargs)
    server = ThreadingHTTPServer((HOST, PORT), handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
