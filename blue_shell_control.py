#!/usr/bin/env python3
"""Root-owned fixed-purpose helper for recycling only the Blue ttyd service."""

from __future__ import annotations

import json
import os
import pwd
import signal
import socket
import struct
import subprocess
import time
from pathlib import Path


SOCKET_PATH = Path("/run/secops-shell-control/control.sock")
BLUE_CGROUP_PROCS = Path("/sys/fs/cgroup/system.slice/ttyd.service/cgroup.procs")
PORTAL_UID = pwd.getpwnam("sda06").pw_uid
MAX_REQUEST_BYTES = 256
ALLOWED_COMMANDS = {"ttyd", "bash"}


def process_is_blue_service_member(pid: int) -> bool:
    """Restrict signaling to ttyd/bash processes inside ttyd.service's cgroup."""

    try:
        command = (Path("/proc") / str(pid) / "comm").read_text(encoding="utf-8").strip()
        cgroup = (Path("/proc") / str(pid) / "cgroup").read_text(encoding="utf-8")
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        return False

    return command in ALLOWED_COMMANDS and "/system.slice/ttyd.service" in cgroup


def blue_service_processes() -> list[int]:
    """Return only validated Blue ttyd/bash PIDs from the service cgroup."""

    process_ids = BLUE_CGROUP_PROCS.read_text(encoding="ascii").split()
    return [pid for value in process_ids if (pid := int(value)) > 1 and process_is_blue_service_member(pid)]


def restart_blue_service() -> tuple[int, int]:
    """Terminate all Blue ttyd/bash processes and restart only ttyd.service."""

    targets = blue_service_processes()
    session_count = 0

    for pid in targets:
        try:
            command = (Path("/proc") / str(pid) / "comm").read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue

        if command == "bash":
            session_count += 1

        if process_is_blue_service_member(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    deadline = time.monotonic() + 1.5
    remaining = targets

    while remaining and time.monotonic() < deadline:
        time.sleep(0.05)
        remaining = [pid for pid in remaining if process_is_blue_service_member(pid)]

    forced = 0

    for pid in remaining:
        if process_is_blue_service_member(pid):
            try:
                os.kill(pid, signal.SIGKILL)
                forced += 1
            except ProcessLookupError:
                pass

    restart = subprocess.run(
        ["/usr/bin/systemctl", "restart", "ttyd.service"],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )

    if restart.returncode != 0:
        raise RuntimeError(restart.stderr.strip() or "Unable to restart ttyd.service.")

    return session_count, forced


def send_response(connection: socket.socket, payload: dict[str, object]) -> None:
    connection.sendall(json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n")


def handle_connection(connection: socket.socket) -> None:
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _peer_pid, peer_uid, _peer_gid = struct.unpack("3i", credentials)

    if peer_uid != PORTAL_UID:
        send_response(connection, {"ok": False, "message": "Unauthorized control client."})
        return

    request = bytearray()

    while len(request) <= MAX_REQUEST_BYTES:
        chunk = connection.recv(MAX_REQUEST_BYTES + 1 - len(request))

        if not chunk:
            break

        request.extend(chunk)

        if b"\n" in chunk:
            break

    if len(request) > MAX_REQUEST_BYTES:
        send_response(connection, {"ok": False, "message": "Control request too large."})
        return

    try:
        payload = json.loads(request.split(b"\n", 1)[0])
    except (json.JSONDecodeError, UnicodeDecodeError):
        send_response(connection, {"ok": False, "message": "Invalid control request."})
        return

    if payload != {"action": "restart-blue"}:
        send_response(connection, {"ok": False, "message": "Unsupported control action."})
        return

    try:
        disconnected, forced = restart_blue_service()
    except (FileNotFoundError, PermissionError, OSError, RuntimeError, subprocess.SubprocessError):
        send_response(connection, {"ok": False, "message": "Unable to recycle the Blue shell service."})
        return

    send_response(
        connection,
        {
            "ok": True,
            "disconnected": disconnected,
            "forced": forced,
            "restarted": True,
            "message": "Blue terminal sessions disconnected and workspace recycled.",
        },
    )


def main() -> None:
    SOCKET_PATH.parent.mkdir(parents=True, exist_ok=True)
    SOCKET_PATH.unlink(missing_ok=True)

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(SOCKET_PATH))
        os.chmod(SOCKET_PATH, 0o660)
        server.listen(4)

        while True:
            connection, _address = server.accept()

            with connection:
                handle_connection(connection)


if __name__ == "__main__":
    main()
