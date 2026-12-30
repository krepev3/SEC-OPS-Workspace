"""Password storage, server-side authorization, expiry and maintenance isolation."""
import http.client
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from admin_auth import AdminAuth, AuthUnavailable, LoginLimited, LoginRejected, SESSION_SECONDS
from backup_utils import project_files
from portable_secops import APP_ROOT, PortableSecOpsHandler
from tool_links import ToolLinks

PASSWORD='test-admin-password-12345'
NEW_PASSWORD='changed-admin-password-98765'


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.auth=AdminAuth(self.root)

    def test_only_salted_password_hash_is_stored_and_secret_is_excluded_from_exports(self):
        self.auth.set_password(PASSWORD);before=self.auth.path.read_bytes()
        self.assertNotIn(PASSWORD.encode(),before);self.assertEqual(self.auth.path.stat().st_mode&0o777,0o600)
        self.assertNotIn(self.auth.path,project_files(self.root))
        self.auth.set_password(PASSWORD);self.assertNotEqual(before,self.auth.path.read_bytes())
        self.assertEqual(list(self.root.glob('.admin-auth-*.tmp')),[])

    def test_missing_corrupt_or_unsafe_configuration_fails_closed(self):
        self.assertFalse(self.auth.configured());self.assertIsNone(self.auth.session('A'*43))
        with self.assertRaises(AuthUnavailable):self.auth.login(PASSWORD,'peer')
        self.auth.path.write_text('{}');os.chmod(self.auth.path,0o600)
        with self.assertRaises(AuthUnavailable):self.auth.login(PASSWORD,'peer')
        self.auth.set_password(PASSWORD);os.chmod(self.auth.path,0o644)
        self.assertFalse(self.auth.configured())

    def test_wrong_passwords_are_limited_then_retry_window_expires(self):
        self.auth.set_password(PASSWORD)
        with patch('admin_auth.time.monotonic',return_value=1000):
            for _ in range(5):
                with self.assertRaises(LoginRejected):self.auth.login('wrong-password-12345','peer')
            with self.assertRaises(LoginLimited):self.auth.login(PASSWORD,'peer')
        with patch('admin_auth.time.monotonic',return_value=1301):self.assertTrue(self.auth.login(PASSWORD,'peer')[0])

    def test_session_tokens_are_random_hashed_revocable_and_expire_server_side(self):
        self.auth.set_password(PASSWORD)
        with patch('admin_auth.time.monotonic',return_value=1000):
            token,_=self.auth.login(PASSWORD,'peer');self.assertIsNotNone(self.auth.session(token));self.assertNotIn(token,self.auth.sessions)
        self.assertIsNone(self.auth.session('tampered'))
        with patch('admin_auth.time.monotonic',return_value=1000+SESSION_SECONDS+1):self.assertIsNone(self.auth.session(token))
        token,_=self.auth.login(PASSWORD,'peer');self.auth.logout(token);self.assertIsNone(self.auth.session(token))

    def test_password_change_revokes_other_sessions_and_requires_current_password(self):
        self.auth.set_password(PASSWORD);one,_=self.auth.login(PASSWORD,'one');two,_=self.auth.login(PASSWORD,'two')
        with self.assertRaises(LoginRejected):self.auth.change_password(one,'wrong-password-123',NEW_PASSWORD,'one')
        new,_=self.auth.change_password(one,PASSWORD,NEW_PASSWORD,'one')
        self.assertIsNone(self.auth.session(one));self.assertIsNone(self.auth.session(two));self.assertTrue(self.auth.session(new))
        with self.assertRaises(LoginRejected):self.auth.login(PASSWORD,'one')
        self.assertTrue(self.auth.login(NEW_PASSWORD,'one')[0])

    def test_local_reset_is_seen_by_a_running_auth_instance_and_failed_save_keeps_old_password(self):
        self.auth.set_password(PASSWORD);token,_=self.auth.login(PASSWORD,'peer')
        with patch('admin_auth.os.replace',side_effect=PermissionError),self.assertRaises(OSError):self.auth.set_password(NEW_PASSWORD)
        self.assertTrue(self.auth.session(token));self.assertTrue(self.auth.login(PASSWORD,'peer')[0])
        AdminAuth(self.root).set_password(NEW_PASSWORD);self.assertIsNone(self.auth.session(token));self.assertTrue(self.auth.login(NEW_PASSWORD,'peer')[0])


class AdminHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        for name in ['catalog.js','maintenance.html','admin-login.html','login.html']:shutil.copy2(APP_ROOT/name,self.root/name)
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=str(self.root)));self.server.tool_links=ToolLinks(self.root);self.server.admin_auth=AdminAuth(self.root);self.server.admin_auth.set_password(PASSWORD)
        threading.Thread(target=self.server.serve_forever,daemon=True).start();self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5);self.addCleanup(self.conn.close)
        self.origin=f'http://127.0.0.1:{self.server.server_port}'

    def post(self,path,action,payload,extra=None):
        headers={'Origin':self.origin,'Content-Type':'application/json','X-SECOPS-Action':action,**(extra or {})}
        self.conn.request('POST',path,json.dumps(payload),headers);response=self.conn.getresponse();data=json.loads(response.read());return response,data

    def login(self):
        response,data=self.post('/api/admin/login','admin-login',{'password':PASSWORD});self.assertEqual(response.status,200);return response.getheader('Set-Cookie').split(';')[0]

    def test_page_and_card_api_require_auth_and_update_cannot_be_called_directly(self):
        self.conn.request('GET','/maintenance.html');r=self.conn.getresponse();r.read();self.assertEqual(r.status,303);self.assertTrue(r.getheader('Location').startswith('/login.html'));self.assertEqual(r.getheader('Cache-Control'),'no-store')
        self.conn.request('GET','/login.html');r=self.conn.getresponse();body=r.read().decode();self.assertEqual(r.status,200);self.assertIn('data-login-form',body);self.assertNotIn('data-admin-cards',body)
        self.conn.request('GET','/api/admin/tools');r=self.conn.getresponse();self.assertEqual(r.status,401);r.read()
        payload={'toolId':'spiderfoot-cti','url':'https://new.example/','previousUrl':self.server.tool_links.defaults['spiderfoot-cti']}
        r,_=self.post('/api/tool-links','tool-link-update',payload);self.assertEqual(r.status,401);self.assertFalse(self.server.tool_links.path.exists())
        cookie=self.login();self.conn.request('GET','/maintenance.html',headers={'Cookie':cookie});r=self.conn.getresponse();self.assertIn('data-admin-cards',r.read().decode())
        self.conn.request('GET','/api/admin/tools',headers={'Cookie':cookie});r=self.conn.getresponse();data=json.loads(r.read());self.assertEqual(r.status,200);self.assertEqual(len(data['tools']),34)
        r,_=self.post('/api/tool-links','tool-link-update',payload,{'Cookie':cookie});self.assertEqual(r.status,200)
        self.conn.request('GET','/api/tool-links',headers={'Cookie':cookie});r=self.conn.getresponse();self.assertEqual(json.loads(r.read())['links']['spiderfoot-cti'],'https://new.example/')
        r,_=self.post('/api/admin/logout','admin-logout',{}, {'Cookie':cookie});self.assertEqual(r.status,200);self.assertIn('Max-Age=0',r.getheader('Set-Cookie'))
        r,_=self.post('/api/tool-links','tool-link-update',payload,{'Cookie':cookie});self.assertEqual(r.status,401)

    def test_login_origin_action_type_cookie_attributes_and_tls_proxy(self):
        for extra,status in [({'Origin':'https://other.test'},403),({'X-SECOPS-Action':''},403),({'Content-Type':'text/plain'},415),({'Sec-Fetch-Site':'cross-site'},403),({'Origin':'http://[invalid'},403)]:
            r,_=self.post('/api/admin/login','admin-login',{'password':PASSWORD},extra);self.assertEqual(r.status,status)
        r,_=self.post('/api/admin/login','admin-login',{'password':PASSWORD},{'Origin':f'https://127.0.0.1:{self.server.server_port}','X-Forwarded-Proto':'https'})
        self.assertEqual(r.status,200);cookie=r.getheader('Set-Cookie');self.assertTrue(cookie.startswith('__Host-secops-admin='));self.assertIn('Secure',cookie);self.assertIn('HttpOnly',cookie);self.assertIn('SameSite=Strict',cookie);self.assertIn('Path=/',cookie)
        r,_=self.post('/api/admin/login','admin-login',{'password':PASSWORD},{'Host':'portal.test','Origin':'http://portal.test'});self.assertEqual(r.status,403)

    def test_password_change_and_expiry_reject_mutations(self):
        cookie=self.login();r,_=self.post('/api/admin/password','admin-password',{'currentPassword':PASSWORD,'newPassword':NEW_PASSWORD},{'Cookie':cookie});self.assertEqual(r.status,200)
        self.conn.request('GET','/api/admin/tools',headers={'Cookie':cookie});r=self.conn.getresponse();self.assertEqual(r.status,401);r.read()
        for session in self.server.admin_auth.sessions.values():session['deadline']=0
        self.conn.request('GET','/api/admin/session',headers={'Cookie':cookie});r=self.conn.getresponse();self.assertFalse(json.loads(r.read())['authenticated'])

    def test_private_config_and_direct_login_document_are_not_served(self):
        self.conn.request('HEAD','/maintenance.html');response=self.conn.getresponse();self.assertEqual(response.status,303);self.assertEqual(response.getheader('Cache-Control'),'no-store');self.assertEqual(response.read(),b'')
        self.conn.request('HEAD','/.admin-auth.json');response=self.conn.getresponse();self.assertEqual(response.status,404);response.read()
        for path in ['/.admin-auth.json','/admin-login.html','/maintenance%2ehtml']:
            self.conn.request('GET',path);r=self.conn.getresponse();self.assertEqual(r.status,404);r.read()


if __name__=='__main__':unittest.main()
