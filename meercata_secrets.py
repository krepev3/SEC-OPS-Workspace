"""Encrypted, private display copies of sensor keys; independent of ingest authentication."""
import hashlib
import ipaddress
import re

from cryptography.fernet import Fernet, InvalidToken
from honeypot_receiver import (IDENTIFIER, HASH, ReceiverError, atomic_private,
                               canonical, decode_body, private_directory, private_file)


def sensor_hostname(value):
    if value is None or value == '': return None
    if not isinstance(value, str) or len(value) > 253 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError('Enter a hostname or IP address without a URL, port or spaces.')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', part) for part in value.split('.')):
            raise ValueError('Enter a valid sensor hostname or IP address.') from None
    return value


class SensorSecrets:
    """Callers coordinate writes using the receiver's settings.lock."""
    def __init__(self, root):
        self.root = root
        self.path = root/'api-secrets.json'
        self.key_path = root/'api-secrets.key'

    def cipher(self, create=False):
        if not self.key_path.exists() and not self.key_path.is_symlink():
            if not create or self.path.exists() or self.path.is_symlink():
                raise OSError('Sensor key storage is unavailable.')
            private_directory(self.root)
            atomic_private(self.key_path, {'schema':1, 'key':Fernet.generate_key().decode('ascii')})
        private_directory(self.root); private_file(self.key_path)
        try:
            if self.key_path.stat().st_size > 1024: raise ValueError()
            key = decode_body(self.key_path.read_bytes())
            if not isinstance(key, dict) or set(key) != {'schema', 'key'} or key['schema'] != 1: raise ValueError()
            return Fernet(key['key'].encode('ascii'))
        except (ValueError, TypeError, AttributeError, UnicodeError, ReceiverError):
            raise OSError('Sensor key storage is unavailable.') from None

    def read(self):
        if not self.path.exists() and not self.path.is_symlink():
            if self.key_path.exists() or self.key_path.is_symlink(): self.cipher()
            return {}
        private_directory(self.root); private_file(self.path)
        try:
            if self.path.stat().st_size > 65536: raise ValueError()
            envelope = decode_body(self.path.read_bytes())
            if not isinstance(envelope, dict) or set(envelope) != {'schema','sealed'} or envelope['schema'] != 1: raise ValueError()
            data = decode_body(self.cipher().decrypt(envelope['sealed'].encode('ascii')))
            if not isinstance(data, dict) or len(data) > 32: raise ValueError()
            for name, row in data.items():
                if not IDENTIFIER.fullmatch(name) or not isinstance(row,dict) or set(row) != {'hostname','tokens'}: raise ValueError()
                sensor_hostname(row['hostname'])
                if not isinstance(row['tokens'],dict) or len(row['tokens']) > 2: raise ValueError()
                for digest, token in row['tokens'].items():
                    if (not HASH.fullmatch(digest) or not isinstance(token,str)
                            or not re.fullmatch(r'[A-Za-z0-9_-]{43}',token)
                            or hashlib.sha256(token.encode()).hexdigest() != digest): raise ValueError()
            return data
        except (ValueError, TypeError, AttributeError, UnicodeError, ReceiverError, InvalidToken):
            raise OSError('Sensor key storage is unavailable.') from None

    def write(self, data):
        if not isinstance(data,dict) or len(data) > 32:
            raise OSError('Sensor key storage exceeds its limit.')
        cipher = self.cipher(create=True)
        atomic_private(self.path, {'schema':1, 'sealed':cipher.encrypt(canonical(data)).decode('ascii')})
