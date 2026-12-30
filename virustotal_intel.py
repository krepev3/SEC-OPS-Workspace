"""Explicit VirusTotal v3 report lookups. Fixed GET endpoints; no uploads/rescan actions."""
from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import re
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

TEST_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
STATS = ('malicious', 'suspicious', 'harmless', 'undetected', 'timeout', 'failure', 'type-unsupported', 'confirmed-timeout')
NOTICE = 'Engine labels are provider observations, not a conclusive verdict. Zero detections or an absent report do not establish safety. Check the analysis date and supporting evidence.'


class VirusTotalError(Exception):
    def __init__(self, state, message, retry_after=None):
        super().__init__(message)
        self.state, self.retry_after = state, retry_after


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise VirusTotalError('unavailable', 'VirusTotal redirected the request. Try again later.')


def clean(value, limit=160):
    return ' '.join(''.join(ch for ch in value if not unicodedata.category(ch).startswith('C')).split())[:limit] if isinstance(value, str) else ''


def stamp(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='seconds') if type(value) in (int, float) and value > 0 else None
    except (ValueError, OverflowError, OSError):
        return None


def public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
        if not ip.is_global or ip.is_multicast or '%' in value:
            raise ValueError
        return str(ip)
    except ValueError:
        raise ValueError('Use a public IPv4 or IPv6 address.') from None


def public_domain(value):
    try:
        result = value.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError('Use a public domain without a URL, port or path.') from None
    labels = result.split('.')
    if len(result) > 253 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in labels) or labels[-1].isdigit() or labels[-1] in {'local', 'internal', 'localhost', 'test', 'invalid', 'example', 'onion', 'i2p'}:
        raise ValueError('Use a public domain without a URL, port or path.')
    return result


def validate(payload):
    if not isinstance(payload, dict) or set(payload) != {'type', 'indicator'}:
        raise ValueError('Choose an indicator type and enter one indicator.')
    kind, value = payload['type'], payload['indicator']
    if not isinstance(kind, str) or kind not in {'hash', 'url', 'domain', 'ip'} or not isinstance(value, str):
        raise ValueError('Choose URL, domain, public IP or file hash.')
    value = value.strip()
    if not value or len(value) > 2048 or any(unicodedata.category(ch).startswith('C') or ch.isspace() for ch in value) or any(ch in value for ch in '\\<>'):
        raise ValueError('Enter one indicator up to 2,048 characters without spaces or control characters.')
    if kind == 'hash':
        if not re.fullmatch(r'(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})', value):
            raise ValueError('Use an MD5, SHA-1 or SHA-256 file hash.')
        value = value.lower(); path = '/files/' + value
    elif kind == 'domain':
        value = public_domain(value); path = '/domains/' + value
    elif kind == 'ip':
        value = public_ip(value); path = '/ip_addresses/' + value
    else:
        try:
            parsed = urllib.parse.urlsplit(value)
            if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.port is not None and not 1 <= parsed.port <= 65535:
                raise ValueError
            try:
                ipaddress.ip_address(parsed.hostname)
            except ValueError:
                public_domain(parsed.hostname)
            else:
                public_ip(parsed.hostname)
            # Fragments are not part of an HTTP request; omit them from the provider query.
            value = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, ''))
        except (ValueError, UnicodeError):
            raise ValueError('Use a complete http:// or https:// URL on a public host, without embedded login credentials.') from None
        path = '/urls/' + base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')
    return kind, value, path


def display(kind, value):
    if kind == 'url':
        parsed = urllib.parse.urlsplit(value)
        value = parsed.scheme + '://' + parsed.netloc + ('/…' if parsed.path not in {'', '/'} or parsed.query else '/')
    return value.replace('https://', 'hxxps://').replace('http://', 'hxxp://').replace('.', '[.]') if kind != 'hash' else value


class VirusTotalClient:
    def __init__(self, settings):
        self.settings, self.lock = settings, threading.Lock()
        self.cache, self.revision, self.next_request = {}, None, 0.0

    def configured(self):
        try:
            return self.settings.snapshot()['virustotal']['configured']
        except OSError:
            return False

    def _credential(self):
        try:
            key, revision = self.settings.credential('virustotal')
        except OSError:
            raise VirusTotalError('unavailable', 'VirusTotal settings could not be read. Ask an administrator to check Maintenance.') from None
        if revision != self.revision:
            self.cache.clear(); self.revision = revision
        if not key:
            raise VirusTotalError('unconfigured', 'Configure a VirusTotal API key in Administrator maintenance.')
        return key, revision

    def _request(self, path, key):
        if not re.fullmatch(r'/(?:files/[a-f0-9]{32,64}|domains/[a-z0-9.-]{1,253}|ip_addresses/[0-9a-f:.]{1,45}|urls/[A-Za-z0-9_-]{1,11000})', path):
            raise VirusTotalError('unavailable', 'Unsupported VirusTotal operation.')
        remaining = self.next_request - time.monotonic()
        if remaining > 0:
            raise VirusTotalError('rate-limited', 'Please wait before the next VirusTotal request.', int(remaining)+1)
        self.next_request = time.monotonic() + 16
        try:
            request = urllib.request.Request('https://www.virustotal.com/api/v3' + path, headers={'x-apikey': key, 'Accept': 'application/json', 'Accept-Encoding': 'identity', 'User-Agent': 'SECOPS-Indicator-Lookup/1.0'})
            with urllib.request.build_opener(NoRedirect).open(request, timeout=8) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError
            data = json.loads(raw)
            if not isinstance(data, dict) or 'error' in data:
                raise ValueError
            return data
        except urllib.error.HTTPError as error:
            code = error.code
            try:
                retry = min(86400, max(1, int(error.headers.get('Retry-After', '60'))))
            except (ValueError, TypeError, AttributeError):
                retry = 60
            error.close()
            if code == 404:
                return None
            if code in (401, 402, 403):
                raise VirusTotalError('access-limited', 'VirusTotal denied access. Check the saved key, account permissions and licensed plan.') from None
            if code in (429, 204):
                self.next_request = time.monotonic() + retry
                raise VirusTotalError('rate-limited', 'VirusTotal quota or request limit reached. Try again later.', retry) from None
            raise VirusTotalError('unavailable', 'VirusTotal could not be checked. Try again later.') from None
        except VirusTotalError:
            raise
        except Exception:
            # Raw provider errors/URLs/headers can contain keys or sensitive indicators.
            raise VirusTotalError('unavailable', 'VirusTotal could not be checked. Try again later.') from None

    def _report(self, data, kind, value):
        obj = data.get('data') if isinstance(data, dict) else None
        wanted = {'hash': 'file', 'url': 'url', 'domain': 'domain', 'ip': 'ip_address'}[kind]
        if not isinstance(obj, dict) or obj.get('type') != wanted or not isinstance(obj.get('attributes'), dict) or not isinstance(obj.get('id'), str):
            raise VirusTotalError('unavailable', 'VirusTotal returned an unexpected report.')
        attributes, identifier = obj['attributes'], obj['id']
        if kind in {'hash', 'url'}:
            if not re.fullmatch(r'[a-fA-F0-9]{64}', identifier):
                raise VirusTotalError('unavailable', 'VirusTotal returned an unexpected report identifier.')
            identifier = identifier.lower()
            if kind == 'hash':
                field = {32:'md5',40:'sha1',64:'sha256'}[len(value)]
                returned_hash = attributes.get(field) or (identifier if field == 'sha256' else '')
                if not isinstance(returned_hash, str) or returned_hash.lower() != value:
                    raise VirusTotalError('unavailable', 'VirusTotal returned a report for a different file hash.')
        else:
            try:
                same = identifier.lower().rstrip('.') == value if kind == 'domain' else public_ip(identifier) == value
            except ValueError:
                same = False
            if not same:
                raise VirusTotalError('unavailable', 'VirusTotal returned a report for a different indicator.')
        raw_stats = attributes.get('last_analysis_stats') if isinstance(attributes.get('last_analysis_stats'), dict) else {}
        stats = {name: raw_stats[name] if type(raw_stats.get(name)) is int and 0 <= raw_stats[name] <= 100000 else None for name in STATS}
        raw_engines = attributes.get('last_analysis_results') if isinstance(attributes.get('last_analysis_results'), dict) else {}
        engines = []
        for name, row in list(raw_engines.items())[:300]:
            if not isinstance(row, dict):
                continue
            category = row.get('category') if row.get('category') in STATS else 'not-supplied'
            engines.append({'name': clean(row.get('engine_name') or name, 100), 'category': category, 'result': clean(row.get('result'), 160) or None})
        engines.sort(key=lambda row: ({'malicious': 0, 'suspicious': 1}.get(row['category'], 2), row['name'].lower()))
        metadata = {}
        if kind == 'hash':
            metadata = {'fileType': clean(attributes.get('type_description')), 'size': attributes.get('size') if type(attributes.get('size')) is int and attributes['size'] >= 0 else None, 'hashes': {field: attributes[field].lower() for field, length in [('md5',32),('sha1',40),('sha256',64)] if isinstance(attributes.get(field), str) and re.fullmatch('[a-fA-F0-9]{'+str(length)+'}', attributes[field])}}
        elif kind == 'ip':
            metadata = {'asn': attributes.get('asn') if type(attributes.get('asn')) is int else None, 'organisation': clean(attributes.get('as_owner'))}
        tags = attributes.get('tags') if isinstance(attributes.get('tags'), list) else []
        categories = attributes.get('categories') if isinstance(attributes.get('categories'), dict) else {}
        return {'state': 'ready', 'stats': stats, 'engines': engines[:120], 'enginesReported': len(raw_engines), 'analysisAt': stamp(attributes.get('last_analysis_date')), 'reputation': attributes.get('reputation') if type(attributes.get('reputation')) is int else None, 'tags': [clean(tag,80) for tag in tags[:20] if isinstance(tag,str)], 'categories': [clean(category,80) for category in list(categories.values())[:20] if isinstance(category,str)], 'metadata': metadata, 'sourceUrl': 'https://www.virustotal.com/gui/' + {'hash':'file','url':'url','domain':'domain','ip':'ip-address'}[kind] + '/' + urllib.parse.quote(identifier, safe='') + '/detection'}

    def lookup(self, payload):
        kind, value, path = validate(payload)
        if not self.lock.acquire(blocking=False):
            raise VirusTotalError('rate-limited', 'Another VirusTotal request is running. Try again shortly.', 2)
        try:
            key, revision = self._credential()
            cache_key, now = hashlib.sha256((kind+'\0'+value).encode()).hexdigest(), time.monotonic()
            cached = self.cache.get(cache_key)
            if cached and now - cached[0] < 300:
                return {**copy.deepcopy(cached[1]), 'cached': True}
            data = self._request(path, key)
            report = self._report(data, kind, value) if data is not None else {'state': 'not-found', 'stats': None, 'engines': [], 'enginesReported': None, 'analysisAt': None, 'sourceUrl': None}
            output = {**report, 'type': kind, 'indicator': display(kind,value), 'checkedAt': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'cached': False, 'notice': NOTICE}
            output = json.loads(json.dumps(output).replace(key, '[redacted]'))
            if self.settings.credential('virustotal')[1] != revision:
                self.cache.clear()
                raise VirusTotalError('unavailable', 'VirusTotal settings changed. Run the lookup again.')
            self.cache = {k: v for k, v in self.cache.items() if now-v[0] < 300}
            if len(self.cache) >= 128:
                self.cache.pop(next(iter(self.cache)))
            self.cache[cache_key] = (time.monotonic(), copy.deepcopy(output))
            return output
        finally:
            self.lock.release()

    def test_connection(self):
        # Known SHA-256 of an empty file: report lookup only, no local file access or upload.
        data = self.lookup({'type': 'hash', 'indicator': TEST_HASH})
        if data['state'] != 'ready':
            raise VirusTotalError('unavailable', 'VirusTotal did not return the connection-test report. Check account access.')
        return {'connected': True, 'message': 'Report access verified using the known empty-file SHA-256. This does not verify your licence or remaining quota.', 'cached': data['cached']}
