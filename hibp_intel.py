"""Opt-in, single-address HIBP breach context. No mailbox/message upload or disk cache."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


class HIBPError(Exception):
    def __init__(self, state, message, retry_after=None):
        super().__init__(message)
        self.state, self.retry_after = state, retry_after


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HIBPError('unavailable', 'HIBP redirected the request. Try again later.')


def address(value):
    if not isinstance(value, str) or len(value) > 254 or value.count('@') != 1:
        raise ValueError('Enter one email address, without a display name or list.')
    value = value.strip()
    local, domain = value.rsplit('@', 1)
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local) or local.startswith('.') or local.endswith('.') or '..' in local:
        raise ValueError('Use a standard email address with an ASCII mailbox name.')
    try:
        domain = domain.encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError('Enter a valid email domain.') from None
    labels = domain.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels) or labels[-1].isdigit() or len(local+'@'+domain) > 254:
        raise ValueError('Enter a valid email domain.')
    return local.lower() + '@' + domain


def short(value, limit=160):
    return ' '.join(value.split())[:limit] if isinstance(value, str) else ''


class HIBPClient:
    def __init__(self, settings):
        self.settings, self.lock = settings, threading.Lock()
        self.cache, self.revision = {}, None
        self.next_request, self.interval = 0.0, 6.1

    def configured(self):
        try:
            return self.settings.snapshot()['hibp']['configured']
        except OSError:
            return False

    def _credential(self):
        try:
            key, revision = self.settings.credential('hibp')
        except OSError:
            raise HIBPError('unavailable', 'HIBP settings could not be read. Ask an administrator to check Maintenance.') from None
        if revision != self.revision:
            self.cache.clear(); self.revision = revision
            self.interval = 6.1
        if not key:
            raise HIBPError('unconfigured', 'Configure a HIBP subscription API key in Administrator maintenance.')
        return key, revision

    def _request(self, path, key):
        if path != '/subscription/status' and not re.fullmatch(r'/breachedAccount/[A-Za-z0-9%._~-]+\?truncateResponse=false', path):
            raise HIBPError('unavailable', 'Unsupported HIBP operation.')
        remaining = self.next_request - time.monotonic()
        if remaining > 0:
            raise HIBPError('rate-limited', 'Please wait before the next HIBP request.', int(remaining) + 1)
        self.next_request = time.monotonic() + self.interval
        try:
            request = urllib.request.Request('https://haveibeenpwned.com/api/v3' + path, headers={'hibp-api-key': key, 'User-Agent': 'SECOPS-BEC-Analysis/1.0', 'Accept': 'application/json', 'Accept-Encoding': 'identity'})
            with urllib.request.build_opener(NoRedirect).open(request, timeout=8) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError
            data = json.loads(raw)
            if not isinstance(data, (dict, list)):
                raise ValueError
            return data
        except urllib.error.HTTPError as error:
            code = error.code
            try:
                retry = min(3600, max(1, int(error.headers.get('Retry-After', '60'))))
            except (ValueError, TypeError, AttributeError):
                retry = 60
            error.close()
            if code == 404 and path.startswith('/breachedAccount/'):
                return []
            if code == 429:
                self.next_request = time.monotonic() + retry
                raise HIBPError('rate-limited', 'HIBP request limit reached. Try again after the indicated wait.', retry) from None
            if code in (401, 402, 403):
                raise HIBPError('access-limited', 'HIBP denied access. Check the saved key and subscription in Maintenance.') from None
            raise HIBPError('unavailable', 'HIBP could not be checked. Try again later.') from None
        except HIBPError:
            raise
        except Exception:
            # Never return provider URLs, raw errors, headers or bodies: these may contain PII/secrets.
            raise HIBPError('unavailable', 'HIBP could not be checked. Try again later.') from None

    def test_connection(self):
        if not self.lock.acquire(blocking=False):
            raise HIBPError('rate-limited', 'Another HIBP request is running. Try again shortly.', 2)
        try:
            key, revision = self._credential()
            data = self._request('/subscription/status', key)
            if not isinstance(data, dict) or not isinstance(data.get('SubscriptionName'), str) or type(data.get('Rpm')) is not int or data['Rpm'] < 1:
                raise HIBPError('unavailable', 'HIBP returned an unexpected subscription response.')
            if self.settings.credential('hibp')[1] != revision:
                raise HIBPError('unavailable', 'HIBP settings changed. Test again.')
            self.interval = max(.2, 60 / data['Rpm'] + .1)
            return json.loads(json.dumps({'connected': True, 'plan': short(data['SubscriptionName']), 'rpm': data['Rpm']}).replace(key, '[redacted]'))
        finally:
            self.lock.release()

    def lookup(self, value):
        email = address(value)
        if not self.lock.acquire(blocking=False):
            raise HIBPError('rate-limited', 'Another HIBP request is running. Try again shortly.', 2)
        try:
            key, revision = self._credential()
            cache_key, now = hashlib.sha256(email.encode()).hexdigest(), time.monotonic()
            cached = self.cache.get(cache_key)
            if cached and now - cached[0] < 300:
                return {**copy.deepcopy(cached[1]), 'email': email, 'cached': True}
            data = self._request('/breachedAccount/' + urllib.parse.quote(email, safe='') + '?truncateResponse=false', key)
            if not isinstance(data, list) or any(not isinstance(row, dict) or not isinstance(row.get('Name'), str) or not isinstance(row.get('DataClasses'), list) for row in data):
                raise HIBPError('unavailable', 'HIBP returned an unexpected breach response.')
            rows = []
            for row in data[:200]:
                rows.append({'name': short(row['Name']), 'title': short(row.get('Title') or row['Name']), 'domain': short(row.get('Domain'), 253), 'breachDate': short(row.get('BreachDate'), 10), 'addedDate': short(row.get('AddedDate'), 40), 'dataClasses': [short(value, 80) for value in row['DataClasses'][:30] if isinstance(value, str)], 'verified': row.get('IsVerified') if isinstance(row.get('IsVerified'), bool) else None, 'spamList': row.get('IsSpamList') is True, 'fabricated': row.get('IsFabricated') is True, 'stealerLog': row.get('IsStealerLog') is True})
            output = {'state': 'found' if data else 'empty', 'breaches': rows, 'count': len(data), 'displayed': len(rows), 'checkedAt': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'cached': False, 'source': 'Have I Been Pwned', 'sourceUrl': 'https://haveibeenpwned.com/', 'notice': 'Breach exposure does not confirm current mailbox compromise or establish whether an email is malicious. No result is not proof of safety. HIBP’s public email API excludes sensitive and retired breaches.'}
            output = json.loads(json.dumps(output).replace(key, '[redacted]'))
            if self.settings.credential('hibp')[1] != revision:
                self.cache.clear()
                raise HIBPError('unavailable', 'HIBP settings changed. Run the lookup again.')
            self.cache = {k: v for k, v in self.cache.items() if now - v[0] < 300}
            if len(self.cache) >= 128:
                self.cache.pop(next(iter(self.cache)))
            self.cache[cache_key] = (time.monotonic(), copy.deepcopy(output))
            return {**output, 'email': email}
        finally:
            self.lock.release()
