"""Read-only Shodan index queries with bounded responses and no raw banners."""
from __future__ import annotations

import copy
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


class ShodanError(Exception):
    def __init__(self, state, message):
        super().__init__(message)
        self.state = state


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ShodanError('unavailable', 'Shodan redirected the request. Try again later.')


def text(value, limit=160):
    return ' '.join(value.split())[:limit] if isinstance(value, str) else ''


def observed(value):
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return stamp.replace(tzinfo=stamp.tzinfo or timezone.utc).astimezone(timezone.utc).isoformat(timespec='seconds')
    except (ValueError, TypeError, AttributeError):
        return None


def public_ip(value):
    try:
        address = ipaddress.ip_address(value)
        return str(address) if address.is_global and not address.is_multicast and '%' not in str(value) else None
    except ValueError:
        return None


def cves(value):
    if not isinstance(value, (dict, list)):
        return []
    rows = []
    for key in sorted(key for key in value if isinstance(key, str))[:200]:
        if not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,19}', key):
            continue
        detail = value.get(key) if isinstance(value, dict) else None
        verified = detail.get('verified') if isinstance(detail, dict) else None
        rows.append({'id': key, 'verified': verified if isinstance(verified, bool) else None})
    return rows


def service(row):
    port = row.get('port')
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    return {'port': port, 'transport': text(row.get('transport'), 12), 'product': text(row.get('product')), 'version': text(row.get('version'), 80), 'observedAt': observed(row.get('timestamp')), 'cves': cves(row.get('vulns'))}


def host(row, ip):
    names = row.get('hostnames') if isinstance(row.get('hostnames'), list) else []
    ports = row.get('ports') if isinstance(row.get('ports'), list) else []
    return {'ip': ip, 'organisation': text(row.get('org')), 'asn': text(row.get('asn'), 32), 'os': text(row.get('os')), 'hostnames': [text(name, 253) for name in names[:20] if isinstance(name, str)], 'ports': sorted({port for port in ports if type(port) is int and 1 <= port <= 65535})[:256], 'observedAt': observed(row.get('last_update')), 'cves': cves(row.get('vulns')), 'services': []}


class ShodanClient:
    def __init__(self, settings):
        self.settings = settings
        self.lock = threading.Lock()
        self.cache = {}
        self.revision = None
        self.last_request = 0.0

    def configured(self):
        try:
            return self.settings.snapshot()['shodan']['configured']
        except OSError:
            return False

    def _credential(self):
        try:
            key, revision = self.settings.credential()
        except OSError:
            raise ShodanError('unavailable', 'Shodan settings could not be read. Ask an administrator to check Maintenance.') from None
        if revision != self.revision:
            self.cache.clear()
            self.revision = revision
        if not key:
            raise ShodanError('unconfigured', 'Configure the Shodan API key in Administrator maintenance.')
        return key, revision

    def _request(self, path, params, key):
        # Paths and parameters are constructed only by the methods below. No arbitrary URLs.
        if path != '/api-info' and path != '/shodan/host/search' and not re.fullmatch(r'/shodan/host/[0-9a-fA-F:.]+', path):
            raise ShodanError('unavailable', 'Unsupported Shodan operation.')
        remaining = 1 - (time.monotonic() - self.last_request)
        if remaining > 0:
            time.sleep(remaining)
        self.last_request = time.monotonic()
        url = 'https://api.shodan.io' + path + '?' + urllib.parse.urlencode({**params, 'key': key})
        try:
            request = urllib.request.Request(url, headers={'Accept': 'application/json', 'Accept-Encoding': 'identity', 'User-Agent': 'SECOPS-Shodan/1.0'})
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
            error.close()
            if code == 404 and path.startswith('/shodan/host/') and path != '/shodan/host/search':
                return None
            if code in (401, 402, 403):
                raise ShodanError('access-limited', 'Shodan denied access. Check the saved key, account plan and query credits in Maintenance.') from None
            if code == 429:
                raise ShodanError('rate-limited', 'Shodan rate limit reached. Try again later.') from None
            raise ShodanError('unavailable', 'Shodan could not be checked. Try again later.') from None
        except ShodanError:
            raise
        except Exception:
            # Provider exception strings and response bodies can contain the API key.
            raise ShodanError('unavailable', 'Shodan could not be checked. Try again later.') from None

    def test_connection(self):
        if not self.lock.acquire(blocking=False):
            raise ShodanError('rate-limited', 'A Shodan request is running. Try again shortly.')
        try:
            key, revision = self._credential()
            data = self._request('/api-info', {}, key)
            if not isinstance(data.get('plan'), str) or type(data.get('query_credits')) is not int or data['query_credits'] < 0:
                raise ShodanError('unavailable', 'Shodan returned an unexpected account response.')
            output = {'connected': True, 'plan': text(data.get('plan'), 80), 'queryCredits': data.get('query_credits') if type(data.get('query_credits')) is int else None}
            if self.settings.credential()[1] != revision:
                raise ShodanError('unavailable', 'Shodan settings changed. Test the connection again.')
            return json.loads(json.dumps(output).replace(key, '[redacted]'))
        finally:
            self.lock.release()

    def lookup(self, kind, query):
        # OSINT validates all inputs first; validate again to keep this API read-only and bounded.
        if kind == 'ip':
            if public_ip(query) != query:
                raise ValueError('Use a public IP address.')
            path, params = '/shodan/host/' + query, {'history': 'false', 'minify': 'false'}
        elif kind in {'domain', 'organisation'}:
            from osint import validate
            _, query, _ = validate({'type': kind, 'query': query, 'sources': ['shodan-api']})
            field = 'hostname' if kind == 'domain' else 'org'
            path, params = '/shodan/host/search', {'query': field + ':"' + query.replace('\\', '\\\\').replace('"', '\\"') + '"', 'page': 1, 'minify': 'true'}
        else:
            raise ValueError('Shodan supports public IP, domain and organisation lookups.')
        if not self.lock.acquire(blocking=False):
            raise ShodanError('rate-limited', 'A Shodan request is running. Try again shortly.')
        try:
            key, revision = self._credential()
            cache_key = (kind, query)
            now = time.monotonic()
            cached = self.cache.get(cache_key)
            if cached and now - cached[0] < 300:
                return {**copy.deepcopy(cached[1]), 'cached': True}
            data = self._request(path, params, key)
            hosts, total = {}, None
            if kind == 'ip' and data is not None:
                if public_ip(data.get('ip_str')) != query or not isinstance(data.get('data'), list):
                    raise ShodanError('unavailable', 'Shodan returned an unexpected host response.')
                item = host(data, query)
                item['services'] = [value for row in data['data'][:100] if isinstance(row, dict) and (value := service(row))]
                item['ports'] = sorted(set(item['ports']) | {row['port'] for row in item['services']})
                hosts[query] = item
            elif kind != 'ip':
                if not isinstance(data, dict) or not isinstance(data.get('matches'), list) or type(data.get('total')) is not int or data['total'] < 0:
                    raise ShodanError('unavailable', 'Shodan returned an unexpected search response.')
                total = data['total']
                for row in data['matches'][:100]:
                    if not isinstance(row, dict) or not (ip := public_ip(row.get('ip_str'))):
                        continue
                    if ip not in hosts and len(hosts) >= 10:
                        continue
                    item = hosts.setdefault(ip, host(row, ip))
                    value = service(row)
                    if value:
                        item['services'].append(value)
                        item['ports'] = sorted(set(item['ports']) | {value['port']})
                    item['observedAt'] = max(filter(None, [item['observedAt'], observed(row.get('timestamp'))]), default=None)
            checked = datetime.now(timezone.utc).isoformat(timespec='seconds')
            output = {'hosts': list(hosts.values()), 'serviceMatches': total, 'retrievedAt': checked, 'cached': False,
                      'message': ('No indexed host returned. This does not establish that the IP is safe.' if kind == 'ip' and not hosts else 'Indexed host details; up to 100 service records shown.' if kind == 'ip' else f'{total} matching service records in Shodan; first page only, up to 100 records grouped into 10 hosts. Filtered searches may use query credits.')}
            output = json.loads(json.dumps(output).replace(key, '[redacted]'))
            if self.settings.credential()[1] != revision:
                self.cache.clear()
                raise ShodanError('unavailable', 'Shodan settings changed. Run the lookup again.')
            self.cache = {k: v for k, v in self.cache.items() if now - v[0] < 300}
            if len(self.cache) >= 128:
                self.cache.pop(next(iter(self.cache)))
            self.cache[cache_key] = (time.monotonic(), copy.deepcopy(output))
            return output
        finally:
            self.lock.release()
