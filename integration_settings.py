"""Local provider credentials. HTTP callers receive masked metadata only."""
from __future__ import annotations

import json
import os
import re
import secrets
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

PROVIDERS = ('shodan', 'hibp', 'virustotal')


class IntegrationConflict(Exception):
    pass


class IntegrationSettings:
    def __init__(self, root):
        self.path = Path(root) / '.provider-secrets.json'
        self.lock = threading.RLock()

    @staticmethod
    def empty():
        return {'apiKey': None, 'revision': None, 'updatedAt': None}

    def _read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {'schema': 1}
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 65536:
                raise OSError('Provider credential file is unavailable.')
            try:
                data = json.loads(stream.read(65537))
                if not isinstance(data, dict) or data.get('schema') != 1 or not set(data) <= {'schema', *PROVIDERS}:
                    raise ValueError
                for provider in PROVIDERS:
                    if provider not in data:
                        continue
                    entry = data[provider]
                    if not isinstance(entry, dict) or set(entry) != {'apiKey', 'revision', 'updatedAt'}:
                        raise ValueError
                    if entry['apiKey'] is not None and not self.valid_key(entry['apiKey'], provider):
                        raise ValueError
                    if not isinstance(entry['revision'], str) or not re.fullmatch(r'[a-f0-9]{32}', entry['revision']) or not isinstance(entry['updatedAt'], str):
                        raise ValueError
                return data
            except (KeyError, TypeError, ValueError, UnicodeError):
                raise OSError('Provider credential file is unavailable.') from None

    @staticmethod
    def valid_key(value, provider='shodan'):
        pattern = r'[a-fA-F0-9]{64}' if provider == 'virustotal' else r'[a-fA-F0-9]{32}' if provider == 'hibp' else r'[A-Za-z0-9_-]{16,128}'
        return isinstance(value, str) and re.fullmatch(pattern, value) is not None

    def credential(self, provider='shodan'):
        """Server-side use only. Never serialize this tuple in HTTP responses."""
        if provider not in PROVIDERS:
            raise ValueError('Unknown provider.')
        with self.lock:
            entry = self._read().get(provider, self.empty())
            return entry['apiKey'], entry['revision']

    def snapshot(self):
        with self.lock:
            data = self._read()
            return {provider: {'configured': bool(entry['apiKey']), 'revision': entry['revision'], 'updatedAt': entry['updatedAt']} for provider in PROVIDERS for entry in [data.get(provider, self.empty())]}

    def update_shodan(self, payload):
        return self.update('shodan', payload)

    def update(self, provider, payload):
        if provider not in PROVIDERS:
            raise ValueError('Unknown provider.')
        if not isinstance(payload, dict) or set(payload) != {'apiKey', 'previousRevision'}:
            raise ValueError('Provide an API key and the current settings revision.')
        value = payload['apiKey']
        if isinstance(value, str):
            value = value.strip()
        if value is not None and not self.valid_key(value, provider):
            raise ValueError('Use a 64-character hexadecimal VirusTotal API key.' if provider == 'virustotal' else 'Use a 32-character hexadecimal HIBP API key.' if provider == 'hibp' else 'Use a Shodan API key of 16–128 letters, numbers, underscores or hyphens.')
        with self.lock:
            data = self._read()
            if payload['previousRevision'] != data.get(provider, self.empty())['revision']:
                raise IntegrationConflict('Settings changed in another session. Reload settings and try again.')
            data[provider] = {'apiKey': value, 'revision': secrets.token_hex(16), 'updatedAt': datetime.now(timezone.utc).isoformat(timespec='seconds')}
            fd, temporary = tempfile.mkstemp(prefix='.provider-secrets-', suffix='.tmp', dir=self.path.parent)
            try:
                with os.fdopen(fd, 'w') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    json.dump(data, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
            finally:
                Path(temporary).unlink(missing_ok=True)
            return self.snapshot()
