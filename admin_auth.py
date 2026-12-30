"""Local administrator password verification and expiring, revocable sessions."""
from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
from pathlib import Path

SESSION_SECONDS = 1800
LOGIN_WINDOW = 300
MAX_FAILURES = 5


class LoginLimited(Exception): pass
class LoginRejected(Exception): pass
class AuthUnavailable(Exception): pass


def password_bytes(value):
    if not isinstance(value, str) or not 12 <= len(value) <= 128 or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError('Use a password of 12–128 characters without control characters.')
    return value.encode('utf-8')


def derive(password, salt):
    return hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64*1024*1024)


class AdminAuth:
    def __init__(self, root):
        self.path = Path(root) / '.admin-auth.json'
        self.lock = threading.RLock()
        self.sessions = {}
        self.failures = {}
        self.hash_slots = threading.BoundedSemaphore(2)

    def record(self):
        try:
            if self.path.is_symlink() or self.path.stat().st_mode & 0o077: raise ValueError
            raw = self.path.read_bytes()
            if len(raw) > 4096: raise ValueError
            data = json.loads(raw)
            if data.get('schema') != 1 or data.get('algorithm') != 'scrypt-32768-8-1' or not re.fullmatch('[a-f0-9]{32}', data.get('salt', '')) or not re.fullmatch('[a-f0-9]{64}', data.get('hash', '')): raise ValueError
            return data
        except (OSError, ValueError, TypeError, AttributeError):
            raise AuthUnavailable('Administrator access is unavailable. Configure the password locally on the portal host.') from None

    def configured(self):
        try: self.record(); return True
        except AuthUnavailable: return False

    def set_password(self, password):
        raw = password_bytes(password); salt = secrets.token_bytes(16)
        data = {'schema': 1, 'algorithm': 'scrypt-32768-8-1', 'salt': salt.hex(), 'hash': derive(raw, salt).hex()}
        with self.lock:
            if self.path.is_symlink(): raise OSError('Password configuration must be a regular file.')
            descriptor, name = tempfile.mkstemp(prefix='.admin-auth-', suffix='.tmp', dir=self.path.parent)
            temporary = Path(name)
            try:
                with os.fdopen(descriptor, 'w') as stream:
                    json.dump(data, stream); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
                os.replace(temporary, self.path)
            finally: temporary.unlink(missing_ok=True)
            self.sessions.clear(); self.failures.clear()

    def _prune(self, now):
        self.sessions = {key: value for key, value in self.sessions.items() if value['deadline'] > now}
        self.failures = {key: [value for value in attempts if now-value < LOGIN_WINDOW] for key, attempts in self.failures.items() if any(now-value < LOGIN_WINDOW for value in attempts)}

    def _verify(self, password, peer):
        now = time.monotonic()
        self._prune(now)
        if len(self.failures.get(peer, [])) >= MAX_FAILURES: raise LoginLimited('Too many unsuccessful attempts. Try again in five minutes.')
        # Reserve the attempt before hashing so simultaneous requests cannot bypass the limit.
        if len(self.failures) >= 512 and peer not in self.failures: raise LoginLimited('Administrator sign-in is busy. Try again later.')
        attempts = self.failures.setdefault(peer, []); attempts.append(now)
        data = self.record()
        try: raw = password_bytes(password)
        except ValueError: raise LoginRejected('The administrator password is incorrect.') from None
        if not self.hash_slots.acquire(blocking=False): raise LoginLimited('Administrator sign-in is busy. Try again shortly.')
        try: matched = hmac.compare_digest(derive(raw, bytes.fromhex(data['salt'])).hex(), data['hash'])
        finally: self.hash_slots.release()
        if not matched: raise LoginRejected('The administrator password is incorrect.')
        self.failures.pop(peer, None)
        return data

    def _issue(self, fingerprint):
        if len(self.sessions) >= 64:
            oldest = min(self.sessions, key=lambda key:self.sessions[key]['deadline']); self.sessions.pop(oldest)
        token = secrets.token_urlsafe(32); expires = time.time()+SESSION_SECONDS
        self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {'deadline': time.monotonic()+SESSION_SECONDS, 'expiresAt': expires, 'fingerprint': fingerprint}
        return token, expires

    def login(self, password, peer):
        with self.lock:
            data = self._verify(password, peer)
            return self._issue(data['hash'])

    def session(self, token):
        if not isinstance(token, str) or not re.fullmatch('[A-Za-z0-9_-]{43}', token): return None
        with self.lock:
            self._prune(time.monotonic())
            try: fingerprint = self.record()['hash']
            except AuthUnavailable: self.sessions.clear(); return None
            value = self.sessions.get(hashlib.sha256(token.encode()).hexdigest())
            if value and hmac.compare_digest(value['fingerprint'], fingerprint): return {'expiresAt':value['expiresAt']}
            return None

    def logout(self, token):
        if isinstance(token,str):
            with self.lock: self.sessions.pop(hashlib.sha256(token.encode()).hexdigest(),None)

    def change_password(self, token, current, new, peer):
        password_bytes(new)
        with self.lock:
            if not self.session(token): raise LoginRejected('Sign in again to change the administrator password.')
            self._verify(current, peer)
            if hmac.compare_digest(current.encode(), new.encode()): raise ValueError('Choose a different new password.')
            self.set_password(new)
            return self._issue(self.record()['hash'])


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Set or reset the SEC//OPS administrator password locally.')
    parser.add_argument('command', choices=['set-password']); args = parser.parse_args()
    first = getpass.getpass('New administrator password: ')
    if first != getpass.getpass('Confirm password: '): raise SystemExit('Passwords do not match; no change made.')
    try: AdminAuth(Path(__file__).resolve().parent).set_password(first)
    except (ValueError,OSError) as error: raise SystemExit(str(error))
    print('Administrator password saved. Existing sessions are invalidated.')
