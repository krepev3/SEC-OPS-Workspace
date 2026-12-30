"""Portal login boundaries, redirects, sessions, HEAD requests and proxy guards."""
import http.client
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from functools import partial
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import quote, urlsplit

from admin_auth import AdminAuth
from honeypot_receiver import HoneypotReceiver
from portal_access import PAGES, safe_destination
from portable_secops import APP_ROOT, PortableSecOpsHandler, ACTION_PATHS, INGEST_PATH

PASSWORD = 'isolated-login-test-password-12345'


class DestinationTests(unittest.TestCase):
    def test_only_known_local_pages_can_be_return_destinations(self):
        for target in ['/', '/honeypot.html#event-history', '/tools.html?category=inventory', '/maintenance.html']:
            self.assertEqual(safe_destination(target), target)
        for target in [None, '', 'https://other.test/', '//other.test/', '/\\other.test',
                       '/login.html', '/api/admin/logout', '/%2f%2fother.test', '/x/../index.html',
                       '/tools.html\r\nLocation: https://other.test', '/'+'a'*2049]:
            self.assertEqual(safe_destination(target), '/')


class PortalHTTPTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='secops-login-test-'); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ['login.html', 'login.css', 'login.js', 'styles.css']:
            shutil.copy2(APP_ROOT/name, self.root/name)
        for path in PAGES-{'/'}:
            (self.root/path.lstrip('/')).write_text('PRIVATE DASHBOARD CONTENT')
        (self.root/'app.js').write_text('PRIVATE APP SCRIPT')
        (self.root/'secops-portal-backup-fixture.zip').write_bytes(b'PRIVATE ARCHIVE')
        class Quiet(PortableSecOpsHandler):
            def log_message(self, *args): pass
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), partial(Quiet, directory=str(self.root)))
        self.server.admin_auth = AdminAuth(self.root); self.server.admin_auth.set_password(PASSWORD)
        self.server.overview = SimpleNamespace(snapshot=Mock(return_value={'private':True}))
        self.server.honeypot = HoneypotReceiver(self.root/'private-state')
        thread = threading.Thread(target=self.server.serve_forever, daemon=True); thread.start()
        self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.origin = f'http://127.0.0.1:{self.server.server_port}'

    def request(self, method, path, payload=None, cookie='', headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        values = {'Origin':self.origin, 'Content-Type':'application/json', 'Cookie':cookie, **(headers or {})}
        connection.request(method, path, json.dumps(payload) if payload is not None else None, values)
        response = connection.getresponse(); body = response.read()
        result = response.status, dict(response.getheaders()), body
        connection.close(); return result

    def login(self):
        status, headers, _ = self.request('POST','/api/admin/login',{'password':PASSWORD},headers={'X-SECOPS-Action':'admin-login'})
        self.assertEqual(status, 200)
        return headers['Set-Cookie'].split(';')[0]

    def test_all_pages_and_archives_redirect_before_disclosing_content(self):
        for method in ['GET','HEAD']:
            for path in sorted(PAGES|{'/secops-portal-backup-fixture.zip', '/runtime-config.js', '/app.js'}):
                with self.subTest(method=method,path=path):
                    status, headers, body = self.request(method,path)
                    self.assertEqual(status,303); self.assertTrue(headers['Location'].startswith('/login.html?next='))
                    self.assertEqual(headers['Cache-Control'],'no-store'); self.assertNotIn(b'PRIVATE',body)

    def test_all_read_apis_require_a_session_without_calling_providers(self):
        paths=['/api/overview','/api/tool-links','/api/osint/sources','/api/bec/status',
               '/api/virustotal/status','/api/intelligence','/api/intelligence-trends',
               '/api/cve-lookup?cve=CVE-2021-44228','/api/threat-intelligence',
               '/api/ransomware-intelligence','/api/threat-actor-activity',
               '/api/honeypot/meercata/events','/api/honeypot/meercata/status',
               '/api/honeypot/meercata/heatmap','/api/admin/tools','/api/admin/integrations','/api/admin/meercata']
        for method in ['GET','HEAD']:
            for path in paths:
                status, _, body = self.request(method,path)
                self.assertEqual(status,401,path)
                if method=='HEAD': self.assertEqual(body,b'')
        self.server.overview.snapshot.assert_not_called()
        self.assertFalse(self.server.honeypot.root.exists())

    def test_post_actions_require_session_before_processing_payloads(self):
        for path, (_, action) in ACTION_PATHS.items():
            if path in {'/api/admin/login','/api/admin/logout'}: continue
            status, _, _ = self.request('POST',path,{},headers={'X-SECOPS-Action':action})
            self.assertEqual(status,401,path)

    def test_public_login_assets_status_and_head_have_no_private_content(self):
        for path in ['/login.html','/login.js','/login.css','/styles.css','/api/admin/session']:
            status, headers, body = self.request('GET',path)
            self.assertEqual(status,200,path); self.assertEqual(headers['Cache-Control'],'no-store')
            self.assertNotIn(b'PRIVATE',body)
            status, _, body = self.request('HEAD',path)
            self.assertEqual(status,200); self.assertEqual(body,b'')
        status, headers, _ = self.request('GET','/login.html')
        self.assertEqual(headers['X-Frame-Options'],'DENY')
        self.assertIn("frame-ancestors 'none'",headers['Content-Security-Policy'])

    def test_login_cookie_grants_access_and_logout_revokes_it(self):
        cookie = self.login()
        self.assertEqual(self.request('GET','/honeypot.html',cookie=cookie)[2],b'PRIVATE DASHBOARD CONTENT')
        self.assertEqual(self.request('GET','/api/overview',cookie=cookie)[0],200)
        self.assertEqual(self.request('GET','/secops-portal-backup-fixture.zip',cookie=cookie)[2],b'PRIVATE ARCHIVE')
        self.assertEqual(self.request('POST','/api/admin/logout',{},cookie,{'X-SECOPS-Action':'admin-logout'})[0],200)
        self.assertEqual(self.request('GET','/api/overview',cookie=cookie)[0],401)
        self.assertEqual(self.request('GET','/honeypot.html',cookie=cookie)[0],303)

    def test_expired_tampered_reset_and_missing_auth_fail_closed(self):
        cookie=self.login()
        for value in self.server.admin_auth.sessions.values(): value['deadline']=0
        self.assertEqual(self.request('GET','/api/overview',cookie=cookie)[0],401)
        self.assertEqual(self.request('GET','/api/overview',cookie='secops-admin-local='+'a'*43)[0],401)
        self.server.admin_auth=None
        self.assertEqual(self.request('GET','/api/overview')[0],401)
        self.assertEqual(self.request('GET','/index.html')[0],303)
        self.assertEqual(json.loads(self.request('GET','/api/admin/session')[2])['configured'],False)

    def test_redirect_target_is_restricted_and_login_loops_are_prevented(self):
        cookie=self.login()
        for target, expected in [('/honeypot.html#event-history','/honeypot.html#event-history'),
                                  ('//other.test/','/'),('https://other.test/','/'),('/login.html','/')]:
            status, headers, _=self.request('GET','/login.html?next='+quote(target,safe=''),cookie=cookie)
            self.assertEqual(status,303); self.assertEqual(headers['Location'],expected)

    def test_head_cannot_read_private_files_or_encoded_aliases(self):
        cookie=self.login()
        for method in ['GET','HEAD']:
            for path in ['/.admin-auth.json','/portable_secops.py','/../admin_auth.py',
                         '/maintenance%2ehtml','/admin-login.html','/%2eadmin-auth.json']:
                self.assertEqual(self.request(method,path,cookie=cookie)[0],404,path)

    def test_proxy_check_is_bodyless_and_uses_the_expected_cookie(self):
        self.assertEqual(self.request('GET','/api/auth/check')[0],401)
        cookie=self.login()
        status, headers, body=self.request('GET','/api/auth/check',cookie=cookie)
        self.assertEqual(status,204); self.assertEqual(body,b''); self.assertEqual(headers['Cache-Control'],'no-store')
        secure_cookie=cookie.replace('secops-admin-local=','__Host-secops-admin=')
        self.assertEqual(self.request('GET','/api/auth/check',cookie=secure_cookie,headers={'X-Forwarded-Proto':'https'})[0],204)
        self.assertEqual(self.request('GET','/api/auth/check',cookie=cookie,headers={'X-Forwarded-Proto':'https'})[0],401)


@unittest.skipUnless(shutil.which('nginx'), 'Nginx is needed for the isolated proxy fixture')
class ProxyGuardTests(unittest.TestCase):
    setUp = PortalHTTPTests.setUp
    request = PortalHTTPTests.request
    login = PortalHTTPTests.login
    def test_real_nginx_guard_protects_direct_routes_and_websocket_handshakes(self):
        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(b'PRIVATE TERMINAL')
            def log_message(self,*args): pass
        upstream=ThreadingHTTPServer(('127.0.0.1',0),Upstream)
        thread=threading.Thread(target=upstream.serve_forever,daemon=True);thread.start()
        self.addCleanup(upstream.server_close);self.addCleanup(upstream.shutdown)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        site=(APP_ROOT/'secops-nginx-auth.conf').read_text().split('server {',2)[2]
        site='server {'+site
        site=site.replace('listen 443 ssl;',f'listen 127.0.0.1:{port};').replace('    listen [::]:443 ssl;','').replace('    http2 on;','')
        site='\n'.join(line for line in site.splitlines() if not line.strip().startswith('ssl_'))
        site=site.replace('127.0.0.1:8080',f'127.0.0.1:{self.server.server_port}')
        for target in [7681,7682,8888]: site=site.replace(f'127.0.0.1:{target}',f'127.0.0.1:{upstream.server_port}')
        configuration=self.root/'nginx.conf'
        configuration.write_text(f'pid {self.root}/nginx.pid; error_log {self.root}/nginx.log; events {{}} http {{ access_log off; client_body_temp_path {self.root}/client; proxy_temp_path {self.root}/proxy;\n'+site+'\n}')
        subprocess.run(['nginx','-t','-p',str(self.root),'-c',str(configuration)],check=True,capture_output=True)
        process=subprocess.Popen(['nginx','-p',str(self.root),'-c',str(configuration),'-g','daemon off; master_process off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1): break
                except OSError: time.sleep(.02)
            else: self.fail('Fixture Nginx did not start')
            cookie=self.login().replace('secops-admin-local=','__Host-secops-admin=')
            for path in ['/terminal/blue/','/terminal/red/','/guacamole/']:
                for headers, expected in [({},303),({'Cookie':cookie},200),
                                           ({'Upgrade':'websocket','Connection':'upgrade'},303)]:
                    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
                    conn.request('GET',path,headers=headers);response=conn.getresponse();body=response.read()
                    conn.close()
                    self.assertEqual(response.status,expected,(path,body))
                    if expected==303: self.assertEqual(urlsplit(response.getheader('Location')).path,'/login.html');self.assertNotIn(b'PRIVATE',body)
            self.server.admin_auth.logout(cookie.split('=',1)[1])
            conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
            conn.request('GET','/terminal/blue/',headers={'Cookie':cookie});response=conn.getresponse();response.read()
            self.assertEqual(response.status,303);conn.close()
        finally:
            process.terminate();process.wait(timeout=5)


if __name__=='__main__': unittest.main()
