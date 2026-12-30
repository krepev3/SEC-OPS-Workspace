"""Read-only local health readings for the SEC//OPS overview."""

from __future__ import annotations

import json
import math
import shutil
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from backup_utils import latest_backup_file


def utc_timestamp(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def format_bytes(value: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024
    return "Unknown"


def run_command(arguments: list[str], *, input_data: bytes | None = None) -> str | None:
    try:
        result = subprocess.run(arguments, input=input_data, capture_output=True, timeout=3, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.decode("utf-8", errors="replace").strip() if result.returncode == 0 else None


def card(state: str, value: str, description: str, rows: list[dict], hint: str) -> dict:
    return dict(state=state, value=value, description=description, rows=rows, hint=hint)


class OverviewStatus:
    """Collect bounded local checks, sharing a short cache between browsers."""

    def __init__(self, project_root: Path, supervisor, https_hostname: str, https_port: int = 443):
        self.project_root = project_root
        self.supervisor = supervisor
        self.https_hostname = https_hostname
        self.https_port = https_port
        self.lock = threading.Lock()
        self.cached_at = 0.0
        self.cached: dict | None = None

    def snapshot(self) -> dict:
        with self.lock:
            if self.cached is not None and time.monotonic() - self.cached_at < 15:
                return self.cached
            checks = dict(services=self.services, host=self.host, terminals=self.terminals,
                          backups=self.backups, https=self.https)
            with ThreadPoolExecutor(max_workers=5, thread_name_prefix="overview") as pool:
                futures = {name: pool.submit(check) for name, check in checks.items()}
                cards = {}
                for name, future in futures.items():
                    try:
                        cards[name] = future.result()
                    except Exception:
                        # One missing platform facility must not hide the other readings.
                        cards[name] = card("unknown", "Unavailable", "Reading could not be collected", [],
                                           "Refresh to retry. Check the local service logs if this continues.")
            self.cached = dict(checkedAt=utc_timestamp(time.time()), refreshSeconds=30, cards=cards)
            self.cached_at = time.monotonic()
            return self.cached

    def services(self) -> dict:
        units = {"secops-portal.service": "Portal", "nginx.service": "Nginx",
                 "docker.service": "Docker", "avahi-daemon.service": "Local discovery"}
        output = run_command(["systemctl", "show", *units, "--no-pager",
                              "--property=Id,ActiveState,UnitFileState"])
        properties = {}
        for block in (output or "").split("\n\n"):
            values = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            properties[values.get("Id")] = values
        rows = []
        for unit, label in units.items():
            values = properties.get(unit, {})
            active = values.get("ActiveState")
            enabled = values.get("UnitFileState")
            state = "unknown" if active is None else "ok" if active == "active" else "error"
            if state == "ok" and enabled not in {"enabled", "enabled-runtime", "static"}:
                state = "warning"
            text = "Unavailable" if active is None else f"{active.capitalize()} · {enabled or 'boot state unknown'}"
            rows.append(dict(label=label, value=text, state=state))
        compose = self.project_root / "guacamole-deployment" / "compose.yaml"
        output = run_command(["docker", "compose", "-f", str(compose), "ps", "--all", "--format", "json"])
        containers = {}
        if output:
            # Compose versions emit either a JSON array or one JSON object per line.
            data = json.loads(output) if output.startswith("[") else [json.loads(line) for line in output.splitlines()]
            containers = {item.get("Service"): item for item in data}
        for service, label in (("guacamole", "Guacamole"), ("guacd", "Guacamole protocol proxy"),
                               ("postgres", "Guacamole database")):
            container = containers.get(service)
            if container is None:
                state, text = ("unknown", "Unavailable") if output is None else ("error", "Not running")
            else:
                running = container.get("State") == "running"
                health = container.get("Health", "")
                state = "error" if not running or health == "unhealthy" else "warning" if health == "starting" else "ok"
                if service in {"guacd", "postgres"} and running and not health:
                    state = "warning"
                text = " · ".join(filter(None, [container.get("State", "unknown").capitalize(), health]))
            rows.append(dict(label=label, value=text, state=state))
        ready = sum(row["state"] == "ok" for row in rows)
        state = "ok" if ready == len(rows) else "error" if any(row["state"] == "error" for row in rows) else "warning"
        if all(row["state"] == "unknown" for row in rows):
            state = "unknown"
        return card(state, f"{ready} / {len(rows)} ready", "Portal and supporting services", rows,
                    "If a service is unavailable, check its local logs. Portable mode may run without systemd or Guacamole.")

    def host(self) -> dict:
        def cpu_times() -> tuple[int, int]:
            values = [int(value) for value in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
            return sum(values), values[3] + values[4]

        total_before, idle_before = cpu_times()
        time.sleep(0.15)
        total_after, idle_after = cpu_times()
        elapsed = total_after - total_before
        cpu = max(0.0, min(100.0, 100 * (1 - (idle_after - idle_before) / elapsed))) if elapsed else 0.0
        memory = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, value = line.split(":", 1)
            memory[key] = int(value.split()[0]) * 1024
        memory_total = memory["MemTotal"]
        memory_used = memory_total - memory.get("MemAvailable", memory["MemFree"])
        memory_percent = 100 * memory_used / memory_total
        disk = shutil.disk_usage(self.project_root)
        disk_percent = 100 * disk.used / disk.total
        uptime = int(float(Path("/proc/uptime").read_text().split()[0]))
        days, remainder = divmod(uptime, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes = remainder // 60
        utilization = max(cpu, memory_percent, disk_percent)
        state = "error" if utilization >= 95 else "warning" if utilization >= 85 else "ok"
        rows = [dict(label="CPU", value=f"{cpu:.0f}% in use"),
                dict(label="Memory", value=f"{format_bytes(memory_used)} / {format_bytes(memory_total)} · {memory_percent:.0f}%"),
                dict(label="Project disk", value=f"{format_bytes(disk.free)} free · {disk_percent:.0f}% used"),
                dict(label="Host uptime", value=f"{days}d {hours}h {minutes}m")]
        return card(state, f"{cpu:.0f}% CPU", f"RAM {memory_percent:.0f}% · disk {disk_percent:.0f}%", rows,
                    "Readings describe the portal host. Review running workloads or free disk space when usage stays high.")

    def terminals(self) -> dict:
        rows = []
        host = self.supervisor.bind_host
        if host in {"0.0.0.0", "::"}:
            host = "127.0.0.1" if host == "0.0.0.0" else "::1"
        with self.supervisor.lock:
            running = {team: process.poll() is None for team, process in self.supervisor.processes.items()}
        for team in ("blue", "red"):
            reachable = False
            if running.get(team):
                try:
                    with socket.create_connection((host, self.supervisor.ports[team]), timeout=0.5):
                        reachable = True
                except OSError:
                    pass
            rows.append(dict(label=f"{team.title()} terminal", value="Ready" if reachable else "Unavailable",
                             state="ok" if reachable else "error"))
        ready = sum(row["state"] == "ok" for row in rows)
        return card("ok" if ready == 2 else "error", f"{ready} / 2 ready", "Blue and Red shell backends", rows,
                    "This checks backend availability. Use Shell Workspaces below to open a terminal; reload a disconnected tab to reconnect.")

    def backups(self) -> dict:
        now = time.time()
        project = latest_backup_file(self.project_root)
        database_root = self.project_root / "backups" / "guacamole"
        candidates = []
        if database_root.is_dir() and not database_root.is_symlink() and not database_root.parent.is_symlink():
            candidates = [path for path in database_root.iterdir()
                          if not path.is_symlink() and path.is_file() and path.stat().st_size > 0
                          and (path.suffix in {".dump", ".sql"} or path.name.endswith(".sql.gz"))]
        database = max(candidates, key=lambda path: path.stat().st_mtime, default=None)
        rows = []
        for label, path in (("Project ZIP", project), ("Guacamole database", database)):
            if path is None:
                rows.append(dict(label=label, value="Not recorded", state="warning"))
                continue
            modified = path.stat().st_mtime
            age = max(0, int((now - modified) // 86400))
            rows.append(dict(label=label, value=f"{age}d old · {format_bytes(path.stat().st_size)}",
                             timestamp=utc_timestamp(modified), state="warning" if age >= 7 else "ok"))
        fresh = sum(row["state"] == "ok" for row in rows)
        return card("ok" if fresh == 2 else "warning", "Current" if fresh == 2 else "Needs attention",
                    f"{fresh} / 2 backups under 7 days", rows,
                    "Project ZIPs exclude the Guacamole database. Track separate database dumps in backups/guacamole/. File dates do not verify a successful restore.")

    def https(self) -> dict:
        if not self.https_hostname:
            return card("unknown", "Not configured", "HTTPS monitoring is disabled", [],
                        "Portable HTTP mode can run without HTTPS. Configure a local HTTPS gateway before monitoring its certificate.")
        context = ssl.create_default_context()
        ca_file = self.project_root / "certs" / "secops-local-ca.crt"
        try:
            if ca_file.is_file():
                context.load_verify_locations(cafile=str(ca_file))
            with socket.create_connection(("127.0.0.1", self.https_port), timeout=1) as connection:
                with context.wrap_socket(connection, server_hostname=self.https_hostname) as secured:
                    certificate = secured.getpeercert()
            expires = ssl.cert_time_to_seconds(certificate["notAfter"])
            starts = ssl.cert_time_to_seconds(certificate["notBefore"])
            trusted = True
        except ssl.SSLCertVerificationError:
            # Read the public certificate even when expired or untrusted, without
            # treating the unverified connection as healthy or returning its bytes.
            unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified.check_hostname = False
            unverified.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection(("127.0.0.1", self.https_port), timeout=1) as connection:
                    with unverified.wrap_socket(connection, server_hostname=self.https_hostname) as secured:
                        certificate_bytes = secured.getpeercert(binary_form=True)
                dates = run_command(["openssl", "x509", "-inform", "DER", "-noout", "-dates"], input_data=certificate_bytes)
                values = dict(line.split("=", 1) for line in (dates or "").splitlines() if "=" in line)
                expires = ssl.cert_time_to_seconds(values["notAfter"])
                starts = ssl.cert_time_to_seconds(values["notBefore"])
            except (OSError, ValueError, KeyError):
                return card("error", "Check certificate", "Certificate verification failed", [],
                            "Check the gateway certificate, hostname, validity dates, and local CA trust.")
            trusted = False
        except (OSError, ValueError, KeyError):
            return card("unknown", "Unavailable", "Local HTTPS gateway not detected", [],
                        "Check Nginx and its HTTPS listener. Portable HTTP mode does not require this gateway.")
        now = time.time()
        days = math.floor((expires - now) / 86400)
        state = "error" if expires <= now or starts > now or not trusted else "warning" if days <= 30 else "ok"
        value = "Expired" if expires <= now else "Not yet valid" if starts > now else f"{days} days left"
        rows = [dict(label="Gateway hostname", value=self.https_hostname),
                dict(label="Certificate expires", timestamp=utc_timestamp(expires), value=""),
                dict(label="Host verification", value="Trusted · hostname matches" if trusted else "Failed",
                     state="ok" if trusted else "error")]
        return card(state, value, "Local gateway certificate", rows,
                    "Renew before expiry. Authorized LAN browsers must also trust the local CA; this check verifies trust on the portal host.")
