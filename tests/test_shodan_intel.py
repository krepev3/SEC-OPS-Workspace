"""Credential boundaries, read-only provider transport, sanitization and HTTP access."""
import http.client
import io
import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from admin_auth import AdminAuth
from backup_utils import project_files
from integration_settings import IntegrationSettings, IntegrationConflict
from osint import OSINTLookup, catalog, DEFAULTS, validate
from portable_secops import PortableSecOpsHandler
from shodan_intel import ShodanClient, ShodanError, NoRedirect

KEY = 'test_shodan_key_1234567890'
HOST = {'ip_str': '8.8.8.8', 'org': 'Example Networks', 'asn': 'AS15169', 'os': 'Linux', 'ports': [53, 443], 'hostnames': ['dns.google'], 'last_update': '2026-12-10T01:02:03', 'vulns': {'CVE-2026-12345': {'verified': True}}, 'data': [{'port': 443, 'transport': 'tcp', 'product': 'nginx', 'version': '1.22', 'timestamp': '2026-12-09T01:02:03Z', 'vulns': {'CVE-2026-54321': {'verified': False}}, 'data': 'raw banner PASSWORD private', 'http': {'html': '<script>private</script>'}}], 'location': {'latitude': 1.234}, 'email': 'private@example.test'}


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.settings = IntegrationSettings(self.root)

    def test_atomic_save_masked_status_remove_and_private_backup_exclusion(self):
        self.assertFalse(self.settings.snapshot()['shodan']['configured'])
        data = self.settings.update_shodan({'apiKey': KEY, 'previousRevision': None})
        self.assertNotIn(KEY, json.dumps(data)); self.assertNotIn('apiKey', json.dumps(data))
        self.assertEqual(self.settings.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.settings.credential()[0], KEY)
        self.assertNotIn(self.settings.path, project_files(self.root))
        removed = self.settings.update_shodan({'apiKey': None, 'previousRevision': data['shodan']['revision']})
        self.assertFalse(removed['shodan']['configured']); self.assertNotIn(KEY, self.settings.path.read_text())
        self.assertIsNone(self.settings.credential()[0])

    def test_invalid_or_stale_updates_preserve_the_existing_secret(self):
        data = self.settings.update_shodan({'apiKey': KEY, 'previousRevision': None})
        before = self.settings.path.read_bytes()
        for value in ['', 'a b', 'x\nHeader: value', 123, '<script>' + KEY]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.settings.update_shodan({'apiKey': value, 'previousRevision': data['shodan']['revision']})
        with self.assertRaises(IntegrationConflict): self.settings.update_shodan({'apiKey': None, 'previousRevision': None})
        with patch('integration_settings.os.replace', side_effect=OSError('disk full')), self.assertRaises(OSError):
            self.settings.update_shodan({'apiKey': 'replacement_key_123456', 'previousRevision': data['shodan']['revision']})
        self.assertEqual(before, self.settings.path.read_bytes())
        self.assertFalse(list(self.root.glob('.provider-secrets-*.tmp')))

    def test_symlink_unreadable_shape_and_shared_permissions_fail_closed(self):
        outside = self.root / 'outside'; outside.write_text('unchanged')
        self.settings.path.symlink_to(outside)
        with self.assertRaises(OSError): self.settings.snapshot()
        with self.assertRaises(OSError): self.settings.update_shodan({'apiKey': KEY, 'previousRevision': None})
        self.assertEqual(outside.read_text(), 'unchanged'); self.settings.path.unlink()
        self.settings.path.write_text('invalid'); self.settings.path.chmod(0o600)
        with self.assertRaises(OSError): self.settings.snapshot()
        self.settings.path.unlink(); self.settings.update_shodan({'apiKey': KEY, 'previousRevision': None})
        self.settings.path.chmod(0o644)
        with self.assertRaises(OSError): self.settings.credential()


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.settings = IntegrationSettings(Path(self.temp.name))
        self.settings.update_shodan({'apiKey': KEY, 'previousRevision': None})
        self.client = ShodanClient(self.settings)

    def test_ip_details_drop_banners_contacts_location_and_keep_provenance(self):
        with patch.object(self.client, '_request', return_value=HOST) as request:
            data = OSINTLookup(self.client).lookup({'type': 'ip', 'query': '8.8.8.8', 'sources': ['shodan-api']})
        self.assertEqual(request.call_args.args, ('/shodan/host/8.8.8.8', {'history': 'false', 'minify': 'false'}, KEY))
        row = data['results'][0]; item = row['host']; svc = item['services'][0]
        self.assertEqual(item['os'], 'Linux'); self.assertEqual(svc['product'], 'nginx'); self.assertEqual(svc['version'], '1.22')
        self.assertEqual(svc['cves'], [{'id': 'CVE-2026-54321', 'verified': False}])
        self.assertEqual(item['observedAt'], '2026-12-10T01:02:03+00:00')
        self.assertEqual(row['url'], 'https://www.shodan.io/host/8.8.8.8'); self.assertIn('retrievedAt', row)
        for value in [KEY, 'raw banner', 'PASSWORD', 'private@example.test', 'latitude', '<script>']:
            self.assertNotIn(value, json.dumps(data))

    def test_domain_and_org_searches_are_bounded_and_do_not_resolve_or_contact_targets(self):
        matches = [{**HOST, 'ip_str': f'8.8.8.{number}', 'port': 443, 'transport': 'tcp', 'product': 'nginx', 'timestamp': '2026-12-01T01:02:03Z'} for number in range(1, 101)]
        with patch.object(self.client, '_request', return_value={'total': 12345, 'matches': matches}) as request:
            for kind, query, expected in [('domain', 'example.com', 'hostname:"example.com"'), ('organisation', 'Example Networks', 'org:"Example Networks"')]:
                data = self.client.lookup(kind, query)
                path, params, _ = request.call_args.args
                self.assertEqual(path, '/shodan/host/search'); self.assertEqual(params, {'query': expected, 'page': 1, 'minify': 'true'})
                self.assertEqual(len(data['hosts']), 10); self.assertEqual(data['serviceMatches'], 12345)
                self.assertIn('service records', data['message']); self.assertIn('credits', data['message'])
        self.assertEqual(request.call_count, 2)

    def test_cache_avoids_duplicate_charges_and_key_rotation_or_removal_invalidates_it(self):
        with patch.object(self.client, '_request', return_value=HOST) as request:
            first = self.client.lookup('ip', '8.8.8.8'); second = self.client.lookup('ip', '8.8.8.8')
            self.assertFalse(first['cached']); self.assertTrue(second['cached']); self.assertEqual(request.call_count, 1)
            second['hosts'][0]['os'] = 'tampered'
            self.assertEqual(self.client.lookup('ip', '8.8.8.8')['hosts'][0]['os'], 'Linux')
            revision = self.settings.snapshot()['shodan']['revision']
            new = self.settings.update_shodan({'apiKey': 'replacement_key_123456', 'previousRevision': revision})
            self.client.lookup('ip', '8.8.8.8'); self.assertEqual(request.call_count, 2)
            self.settings.update_shodan({'apiKey': None, 'previousRevision': new['shodan']['revision']})
            with self.assertRaises(ShodanError) as raised: self.client.lookup('ip', '8.8.8.8')
            self.assertEqual(raised.exception.state, 'unconfigured'); self.assertEqual(len(self.client.cache), 0)

    def test_cache_expiry_and_concurrency_limit(self):
        with patch.object(self.client, '_request', return_value=HOST) as request:
            self.client.lookup('ip', '8.8.8.8')
            key = ('ip', '8.8.8.8'); stamp, data = self.client.cache[key]; self.client.cache[key] = (stamp - 301, data)
            self.client.lookup(*key); self.assertEqual(request.call_count, 2)
        self.client.lock.acquire()
        try:
            with self.assertRaises(ShodanError) as raised: self.client.test_connection()
            self.assertEqual(raised.exception.state, 'rate-limited')
        finally: self.client.lock.release()

    def test_missing_denied_and_empty_are_not_conflated(self):
        owner = OSINTLookup(self.client); payload = {'type': 'ip', 'query': '8.8.8.8', 'sources': ['shodan-api']}
        with patch.object(self.client, '_request', return_value=None): data = owner.lookup(payload)
        self.assertEqual(data['sources'][0]['state'], 'empty'); self.assertEqual(data['sources'][0]['count'], 0)
        self.assertIn('safe', data['sources'][0]['message'])
        self.client.cache.clear()
        with patch.object(self.client, '_request', side_effect=ShodanError('access-limited', 'Access denied.')): data = owner.lookup(payload)
        self.assertTrue(data['partial']); self.assertEqual(data['sources'][0]['state'], 'access-limited'); self.assertIsNone(data['sources'][0]['count'])
        data = OSINTLookup().lookup(payload)
        self.assertEqual(data['sources'][0]['state'], 'unconfigured'); self.assertIsNone(data['sources'][0]['count'])

    def test_fixed_https_transport_no_redirects_errors_redacted_and_response_bounded(self):
        class Response:
            def __init__(self, raw): self.raw = raw
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, limit): return self.raw[:limit]
        with patch('shodan_intel.time.sleep'), patch('shodan_intel.urllib.request.build_opener') as opener:
            opener.return_value.open.return_value = Response(json.dumps(HOST).encode())
            self.client.lookup('ip', '8.8.8.8')
            req = opener.return_value.open.call_args.args[0]; parsed = urllib.parse.urlsplit(req.full_url)
            self.assertEqual(parsed.scheme, 'https'); self.assertEqual(parsed.hostname, 'api.shodan.io'); self.assertEqual(parsed.path, '/shodan/host/8.8.8.8')
            self.assertEqual(req.get_method(), 'GET'); self.assertEqual(urllib.parse.parse_qs(parsed.query)['key'], [KEY])
            for code, expected in [(401,'access-limited'), (403,'access-limited'), (429,'rate-limited'), (500,'unavailable')]:
                error = urllib.error.HTTPError(req.full_url, code, KEY, {}, io.BytesIO(KEY.encode()))
                opener.return_value.open.side_effect = error
                with self.subTest(code=code), self.assertRaises(ShodanError) as raised: self.client._request('/api-info', {}, KEY)
                self.assertEqual(raised.exception.state, expected); self.assertNotIn(KEY, str(raised.exception)); self.assertTrue(error.fp.closed)
            opener.return_value.open.side_effect = RuntimeError('https://api.shodan.io?key=' + KEY)
            with self.assertRaises(ShodanError) as raised: self.client._request('/api-info', {}, KEY)
            self.assertNotIn(KEY, str(raised.exception))
            opener.return_value.open.side_effect = None
            for raw in [b'[]', b'invalid', b'x'*(2*1024*1024+1), b'{"error":"' + KEY.encode() + b'"}']:
                opener.return_value.open.return_value = Response(raw)
                with self.assertRaises(ShodanError): self.client._request('/api-info', {}, KEY)
            for path in ['/shodan/scan', 'https://localhost/', '/shodan/host/127.0.0.1?x=y']:
                with self.assertRaises(ShodanError): self.client._request(path, {}, KEY)
        with self.assertRaises(ShodanError): NoRedirect().redirect_request(None, None, 302, '', {}, 'http://127.0.0.1/')

    def test_connection_test_whitelists_account_metadata_and_malformed_data_fails(self):
        with patch.object(self.client, '_request', return_value={'plan': 'developer', 'query_credits': 42, 'scan_credits': 99, 'api_key': KEY, 'account': {'email': 'private@example.test'}}):
            self.assertEqual(self.client.test_connection(), {'connected': True, 'plan': 'developer', 'queryCredits': 42})
        with patch.object(self.client, '_request', return_value={}), self.assertRaises(ShodanError): self.client.test_connection()
        with patch.object(self.client, '_request', return_value={**HOST, 'org': KEY}):
            self.assertNotIn(KEY, json.dumps(self.client.lookup('ip', '8.8.8.8')))

    def test_invalid_target_input_cannot_reach_provider_and_api_is_explicit_opt_in(self):
        with patch.object(self.client, '_request') as request:
            for kind, query in [('ip','127.0.0.1'), ('ip','10.0.0.1'), ('ip','169.254.169.254'), ('ip','::1'), ('domain','https://example.com/'), ('domain','localhost'), ('person','A Name'), ('organisation','Example org:other')]:
                with self.subTest(kind=kind,query=query), self.assertRaises(ValueError): self.client.lookup(kind, query)
            request.assert_not_called()
        self.assertTrue(all('shodan-api' not in defaults for defaults in DEFAULTS.values()))
        source = next(item for item in catalog(True)['sources'] if item['id']=='shodan-api')
        self.assertTrue(source['configured']); self.assertEqual(source['types'], ['domain', 'ip', 'organisation'])
        with self.assertRaises(ValueError): validate({'type': 'person', 'query': 'A Name', 'sources': ['shodan-api']})


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        class Quiet(PortableSecOpsHandler):
            def log_message(self, *args): pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=str(root)))
        self.server.integrations = IntegrationSettings(root); self.server.shodan = ShodanClient(self.server.integrations)
        self.server.osint = OSINTLookup(self.server.shodan); self.server.admin_auth = AdminAuth(root)
        self.server.admin_auth.set_password('test-only-admin-password-12345')
        token, _ = self.server.admin_auth.login('test-only-admin-password-12345', '127.0.0.1')
        self.cookie = 'secops-admin-local=' + token
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3); self.addCleanup(self.conn.close)
        self.origin = f'http://127.0.0.1:{self.server.server_port}'

    def call(self, method, path, payload=None, **changes):
        headers = {'Origin': self.origin, 'Content-Type': 'application/json', 'Cookie': self.cookie, 'X-SECOPS-Action': 'shodan-test' if path.endswith('/test') else 'shodan-settings', **changes}
        self.conn.request(method, path, json.dumps(payload) if payload is not None else None, headers)
        response = self.conn.getresponse(); raw = response.read()
        return response.status, response, raw

    def test_admin_save_metadata_test_remove_and_public_osint_never_expose_key(self):
        status, response, raw = self.call('POST', '/api/admin/integrations/shodan', {'apiKey': KEY, 'previousRevision': None})
        self.assertEqual(status, 200); self.assertEqual(response.getheader('Cache-Control'), 'no-store'); self.assertNotIn(KEY.encode(), raw)
        revision = json.loads(raw)['shodan']['revision']
        status, _, raw = self.call('GET', '/api/admin/integrations'); self.assertEqual(status,200); self.assertNotIn(KEY.encode(), raw)
        with patch.object(self.server.shodan, '_request', return_value={'plan': 'developer', 'query_credits': 10, 'key': KEY}):
            status, _, raw = self.call('POST', '/api/admin/integrations/shodan/test', {})
        self.assertEqual(status,200); self.assertEqual(json.loads(raw)['queryCredits'],10); self.assertNotIn(KEY.encode(), raw)
        status, _, raw = self.call('GET', '/api/osint/sources')
        self.assertEqual(status,200); self.assertTrue(next(item for item in json.loads(raw)['sources'] if item['id']=='shodan-api')['configured']); self.assertNotIn(KEY.encode(), raw)
        status, _, _ = self.call('GET', '/.provider-secrets.json', Cookie=''); self.assertEqual(status,404)
        status, _, raw = self.call('POST', '/api/admin/integrations/shodan', {'apiKey': None, 'previousRevision': revision})
        self.assertEqual(status,200); self.assertFalse(json.loads(raw)['shodan']['configured'])

    def test_all_settings_paths_require_auth_same_origin_action_header_and_json(self):
        status, _, _ = self.call('GET', '/api/admin/integrations', Cookie=''); self.assertEqual(status,401)
        for path, payload in [('/api/admin/integrations/shodan', {'apiKey': KEY, 'previousRevision': None}), ('/api/admin/integrations/shodan/test', {})]:
            for headers, expected in [({'Cookie': ''},401), ({'Origin': 'https://other.test'},403), ({'Sec-Fetch-Site': 'cross-site'},403), ({'X-SECOPS-Action': ''},403), ({'Content-Type': 'text/plain'},415)]:
                with self.subTest(path=path,headers=headers): self.assertEqual(self.call('POST', path, payload, **headers)[0],expected)
        self.assertEqual(self.call('POST', '/api/admin/integrations/shodan/test', {'unexpected': True})[0],400)
        self.assertEqual(self.call('POST', '/api/admin/integrations/shodan', {'extra': 'x'*1025})[0],413)
        self.assertFalse(self.server.integrations.snapshot()['shodan']['configured'])


if __name__ == '__main__': unittest.main()
