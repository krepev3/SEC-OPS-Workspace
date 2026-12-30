"""Persistent, shared URL overrides for the SEC//OPS tool catalogue."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


MAX_URL_LENGTH = 4096
MAX_SETTINGS_BYTES = 2 * 1024 * 1024


def validate_url(value: object) -> str:
    """Allow explicit HTTP(S) destinations, including LAN hosts, ports and IPv6."""
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ValueError("Enter a URL of up to 4,096 characters.")
    if re.search(r"[\s\\\x00-\x1f\x7f]", value):
        raise ValueError("Use a URL without spaces, control characters, or backslashes.")
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme in {"http", "https"} and parsed.netloc and parsed.hostname
                 and parsed.username is None and parsed.password is None
                 and (parsed.port is None or 1 <= parsed.port <= 65535))
        host = parsed.hostname or ""
        if not valid or any(character in host for character in '<>"\'{}|^`%'):
            raise ValueError
        # URL parsers otherwise accept an empty port or an empty user-info prefix.
        if parsed.netloc.endswith(":") or "@" in parsed.netloc:
            raise ValueError
    except ValueError:
        raise ValueError("Use a complete http:// or https:// URL with a valid host and port, without login credentials.") from None
    return value


class LinkConflict(ValueError):
    """The tool URL changed since the editor was opened."""


class ToolLinks:
    def __init__(self, root: Path) -> None:
        source = (root / "catalog.js").read_text(encoding="utf-8")
        marker = "window.SECOPS_CATALOG = Object.freeze("
        if marker not in source:
            raise ValueError("The tool catalogue could not be read.")
        catalog, _ = json.JSONDecoder().raw_decode(source.split(marker, 1)[1].lstrip())
        self.defaults = {tool["id"]: validate_url(tool["url"])
                         for tool in catalog["tools"] if tool["access"] != "SEC//OPS"}
        self.path = root / "tool-links.json"
        self.lock = threading.Lock()

    def _read(self) -> dict:
        try:
            with self.path.open("rb") as stream:
                raw = stream.read(MAX_SETTINGS_BYTES + 1)
        except FileNotFoundError:
            return {"schema": 1, "overrides": {}, "updatedAt": None}
        if len(raw) > MAX_SETTINGS_BYTES:
            raise ValueError("The saved tool links file is too large.")
        data = json.loads(raw)
        if (not isinstance(data, dict) or data.get("schema") != 1
                or not isinstance(data.get("overrides"), dict)
                or not isinstance(data.get("updatedAt"), (str, type(None)))):
            raise ValueError("The saved tool links file is invalid.")
        # Retired catalogue IDs do not become new editable resources.
        overrides = {key: validate_url(value) for key, value in data["overrides"].items()
                     if key in self.defaults}
        return {"schema": 1, "overrides": overrides, "updatedAt": data.get("updatedAt")}

    def _snapshot(self, data: dict) -> dict:
        return {"links": self.defaults | data["overrides"], "updatedAt": data["updatedAt"]}

    def snapshot(self) -> dict:
        with self.lock:
            return self._snapshot(self._read())

    def update(self, payload: object) -> dict:
        if not isinstance(payload, dict) or set(payload) != {"toolId", "url", "previousUrl"}:
            raise ValueError("Provide a tool, its new URL, and its previously loaded URL.")
        tool_id = payload["toolId"]
        if not isinstance(tool_id, str) or tool_id not in self.defaults:
            raise ValueError("Choose an editable tool from the directory.")
        value = payload["url"]
        if value is not None:
            value = validate_url(value)
        if not isinstance(payload["previousUrl"], str):
            raise ValueError("Reload the saved tool URL before editing it.")
        with self.lock:
            # A corrupt settings file must not be silently overwritten.
            try:
                data = self._read()
            except (ValueError, UnicodeDecodeError) as error:
                raise OSError("Saved tool links could not be read.") from error
            current = data["overrides"].get(tool_id, self.defaults[tool_id])
            if payload["previousUrl"] != current:
                raise LinkConflict("This URL was changed elsewhere. Close and reopen the editor to load it, then try again.")
            if value is None or value == self.defaults[tool_id]:
                data["overrides"].pop(tool_id, None)
            else:
                data["overrides"][tool_id] = value
            data["updatedAt"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            descriptor, temporary_name = tempfile.mkstemp(prefix=".tool-links-", suffix=".tmp", dir=self.path.parent)
            temporary = Path(temporary_name)
            try:
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    json.dump(data, stream, ensure_ascii=True, indent=2)
                    stream.write("\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
            finally:
                temporary.unlink(missing_ok=True)
            return {"ok": True, **self._snapshot(data)}
