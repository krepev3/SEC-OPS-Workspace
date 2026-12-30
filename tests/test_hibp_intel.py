"""HIBP consent boundary, protected settings, errors, sanitization and HTTP contracts."""
import http.client
import io
import json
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
from hibp_intel import HIBPClient, HIBPError, NoRedirect, address
from integration_settings import IntegrationSettings, IntegrationConflict
from portable_secops import PortableSecOpsHandler

KEY='1234567890abcdef1234567890abcdef'
SHODAN='existing_shodan_key_123456'
BREACH={'Name':'ExampleBreach','Title':'Example breach','Domain':'example.com','BreachDate':'2020-01-02','AddedDate':'2021-01-02T00:00:00Z','DataClasses':['Email addresses','Passwords'],'IsVerified':True,'IsSpamList':False,'Description':'<script>not retained</script>','LogoPath':'https://tracker.example/pixel','credentials':'not retained'}


class HIBPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.settings=IntegrationSettings(Path(self.temp.name))
        self.settings.update('hibp',{'apiKey':KEY,'previousRevision':None})
        self.client=HIBPClient(self.settings)

    def test_existing_shodan_credentials_survive_hibp_save_rotation_and_removal(self):
        shodan=self.settings.update_shodan({'apiKey':SHODAN,'previousRevision':None})['shodan']
        saved=json.loads(self.settings.path.read_text())['shodan']
        for key in ['f'*32,None]:
            self.settings.update('hibp',{'apiKey':key,'previousRevision':self.settings.snapshot()['hibp']['revision']})
            self.assertEqual(json.loads(self.settings.path.read_text())['shodan'],saved)
        self.assertEqual(self.settings.credential(),(SHODAN,shodan['revision']))
        self.assertNotIn(KEY,json.dumps(self.settings.snapshot()));self.assertNotIn(SHODAN,json.dumps(self.settings.snapshot()))
        self.assertNotIn(self.settings.path,project_files(self.settings.path.parent))
        self.assertEqual(self.settings.path.stat().st_mode&0o777,0o600)

    def test_legacy_shodan_only_store_reads_without_rewrite(self):
        data={'schema':1,'shodan':{'apiKey':SHODAN,'revision':'a'*32,'updatedAt':'2026-12-13'}}
        self.settings.path.write_text(json.dumps(data));before=self.settings.path.read_bytes()
        self.assertEqual(self.settings.credential(),(SHODAN,'a'*32));self.assertFalse(self.settings.snapshot()['hibp']['configured'])
        self.assertEqual(before,self.settings.path.read_bytes())

    def test_invalid_keys_or_conflict_do_not_damage_either_provider(self):
        before=self.settings.path.read_bytes()
        for key in ['not-a-hibp-key','a'*31,'x'*32,12,'f'*32+'\nextra']:
            with self.subTest(key=key),self.assertRaises(ValueError):self.settings.update('hibp',{'apiKey':key,'previousRevision':self.settings.snapshot()['hibp']['revision']})
        with self.assertRaises(IntegrationConflict):self.settings.update('hibp',{'apiKey':None,'previousRevision':None})
        self.assertEqual(before,self.settings.path.read_bytes())

    def test_email_validation_does_not_allow_lists_names_urls_or_control_injection(self):
        self.assertEqual(address(' USER@ExAmPlE.COM '),'user@example.com')
        self.assertEqual(address('user+case@example.com'),'user+case@example.com')
        for value in ['A Name <a@example.com>','a@example.com,b@example.com','https://example.com','a@example.com\r\nX-Test: bad','a@localhost','a..b@example.com','a@127.0.0.1',[],None,'a b@example.com']:
            with self.subTest(value=value),self.assertRaises(ValueError):address(value)

    def test_lookup_retains_breach_context_only_and_does_not_return_key_html_or_credentials(self):
        with patch.object(self.client,'_request',return_value=[BREACH]) as request:
            data=self.client.lookup('User@example.com')
        self.assertEqual(request.call_args.args,('/breachedAccount/user%40example.com?truncateResponse=false',KEY))
        self.assertEqual(data['state'],'found');self.assertEqual(data['count'],1);self.assertEqual(data['email'],'user@example.com')
        self.assertEqual(data['breaches'][0]['dataClasses'],['Email addresses','Passwords'])
        self.assertIn('does not confirm',data['notice'])
        for value in [KEY,'<script>','not retained','tracker.example']:
            self.assertNotIn(value,json.dumps(data))

    def test_successful_empty_is_different_from_access_denial_missing_key_or_bad_payload(self):
        with patch.object(self.client,'_request',return_value=[]):data=self.client.lookup('user@example.com')
        self.assertEqual(data['state'],'empty');self.assertEqual(data['count'],0)
        self.client.cache.clear()
        with patch.object(self.client,'_request',side_effect=HIBPError('access-limited','Access denied.')),self.assertRaises(HIBPError) as raised:self.client.lookup('user@example.com')
        self.assertEqual(raised.exception.state,'access-limited')
        with patch.object(self.client,'_request',return_value=[{'error':'bad'}]),self.assertRaises(HIBPError):self.client.lookup('user@example.com')
        self.settings.update('hibp',{'apiKey':None,'previousRevision':self.settings.snapshot()['hibp']['revision']})
        with self.assertRaises(HIBPError) as raised:self.client.lookup('user@example.com')
        self.assertEqual(raised.exception.state,'unconfigured')

    def test_memory_cache_is_bounded_address_hashed_and_rotation_invalidates_access(self):
        with patch.object(self.client,'_request',return_value=[BREACH]) as request:
            first=self.client.lookup('user@example.com');second=self.client.lookup('USER@example.com')
            self.assertFalse(first['cached']);self.assertTrue(second['cached']);self.assertEqual(request.call_count,1)
            self.assertNotIn('user@example.com',str(self.client.cache))
            second['breaches'][0]['title']='modified'
            self.assertEqual(self.client.lookup('user@example.com')['breaches'][0]['title'],'Example breach')
            self.settings.update('hibp',{'apiKey':'f'*32,'previousRevision':self.settings.snapshot()['hibp']['revision']})
            self.client.lookup('user@example.com');self.assertEqual(request.call_count,2)

    def test_connection_test_whitelists_subscription_and_updates_request_interval(self):
        with patch.object(self.client,'_request',return_value={'SubscriptionName':'Core','Rpm':30,'api_key':KEY,'email':'private@example.com'}):
            data=self.client.test_connection()
        self.assertEqual(data,{'connected':True,'plan':'Core','rpm':30});self.assertAlmostEqual(self.client.interval,2.1)
        with patch.object(self.client,'_request',return_value={}),self.assertRaises(HIBPError):self.client.test_connection()
        self.client.lock.acquire()
        try:
            with self.assertRaises(HIBPError):self.client.test_connection()
        finally:self.client.lock.release()

    def test_fixed_https_get_key_header_user_agent_no_redirect_and_redacted_errors(self):
        class Response:
            def __init__(self,data):self.data=data
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,limit):return self.data[:limit]
        with patch('hibp_intel.urllib.request.build_opener') as opener:
            opener.return_value.open.return_value=Response(json.dumps([BREACH]).encode())
            self.client.lookup('user@example.com');req=opener.return_value.open.call_args.args[0];parsed=urllib.parse.urlsplit(req.full_url)
            self.assertEqual(parsed.scheme,'https');self.assertEqual(parsed.hostname,'haveibeenpwned.com');self.assertNotIn(KEY,req.full_url)
            self.assertEqual(req.get_header('Hibp-api-key'),KEY);self.assertEqual(req.get_method(),'GET');self.assertIn('SECOPS',req.get_header('User-agent'))
            for code,state in [(401,'access-limited'),(403,'access-limited'),(429,'rate-limited'),(500,'unavailable')]:
                self.client.next_request=0;error=urllib.error.HTTPError(req.full_url,code,KEY,{'Retry-After':'17'},io.BytesIO(KEY.encode()));opener.return_value.open.side_effect=error
                with self.subTest(code=code),self.assertRaises(HIBPError) as raised:self.client._request('/subscription/status',KEY)
                self.assertEqual(raised.exception.state,state);self.assertNotIn(KEY,str(raised.exception));self.assertNotIn('user@example.com',str(raised.exception));self.assertTrue(error.fp.closed)
                if code==429:self.assertEqual(raised.exception.retry_after,17)
            self.client.next_request=0;opener.return_value.open.side_effect=None
            for raw in [b'[]',b'invalid',b'x'*(2*1024*1024+1)]:
                self.client.next_request=0;opener.return_value.open.return_value=Response(raw)
                if raw==b'[]':self.assertEqual(self.client._request('/breachedAccount/a%40example.com?truncateResponse=false',KEY),[])
                else:
                    with self.assertRaises(HIBPError):self.client._request('/subscription/status',KEY)
            for path in ['/stealerLogsByEmail/example','/breachedDomain/example.com','https://localhost/','/subscription/status?key='+KEY]:
                with self.assertRaises(HIBPError):self.client._request(path,KEY)
        with self.assertRaises(HIBPError):NoRedirect().redirect_request(None,None,302,'',{},'http://127.0.0.1/')

    def test_transport_404_returns_empty_and_rate_limit_does_not_perform_network(self):
        error=urllib.error.HTTPError('https://haveibeenpwned.com/api/v3/breachedAccount/a%40example.com',404,'',{},io.BytesIO())
        with patch('hibp_intel.urllib.request.build_opener') as opener:
            opener.return_value.open.side_effect=error
            self.assertEqual(self.client._request('/breachedAccount/a%40example.com?truncateResponse=false',KEY),[])
            opener.reset_mock();self.client.next_request=time.monotonic()+20
            with self.assertRaises(HIBPError) as raised:self.client._request('/subscription/status',KEY)
            self.assertEqual(raised.exception.state,'rate-limited');opener.assert_not_called()


class BECHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name)
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=str(root)))
        self.server.integrations=IntegrationSettings(root);self.server.hibp=HIBPClient(self.server.integrations);self.server.admin_auth=AdminAuth(root)
        self.server.admin_auth.set_password('test-admin-password-123456');token,_=self.server.admin_auth.login('test-admin-password-123456','127.0.0.1');self.cookie='secops-admin-local='+token
        threading.Thread(target=self.server.serve_forever,daemon=True).start();self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3);self.addCleanup(self.conn.close)
        self.origin=f'http://127.0.0.1:{self.server.server_port}'

    def call(self,path,payload,action,**changes):
        headers={'Origin':self.origin,'Content-Type':'application/json','X-SECOPS-Action':action,**({'Cookie':self.cookie} if not path.startswith('/api/admin/') else {}),**changes};self.conn.request('POST',path,json.dumps(payload),headers);r=self.conn.getresponse();return r.status,r,json.loads(r.read())

    def test_local_analysis_does_not_contact_hibp_and_has_no_store_response(self):
        with patch.object(self.server.hibp,'lookup') as provider:
            status,response,data=self.call('/api/bec/analyze',{'rawEmail':'From: a@vendor.com\nSubject: Hi\n\nHello','expectedDomain':'','gateway':''},'bec-analyze')
        provider.assert_not_called();self.assertEqual(status,200);self.assertEqual(response.getheader('Cache-Control'),'no-store');self.assertNotIn('rawEmail',data)
        self.assertEqual(self.call('/api/bec/analyze',{},'bec-analyze')[0],400)

    def test_local_and_external_posts_require_origin_action_json_and_bounded_input(self):
        for path,body,action in [('/api/bec/analyze',{'rawEmail':'Subject: Hi\n\nHello','expectedDomain':'','gateway':''},'bec-analyze'),('/api/bec/breach-check',{'email':'user@example.com'},'hibp-lookup')]:
            for headers,expected in [({'Origin':'https://other.test'},403),({'X-SECOPS-Action':'wrong'},403),({'Sec-Fetch-Site':'cross-site'},403),({'Content-Type':'text/plain'},415)]:
                self.assertEqual(self.call(path,body,action,**headers)[0],expected)
        self.assertEqual(self.call('/api/bec/breach-check',{'email':'x'*1025},'hibp-lookup')[0],413)
        self.assertEqual(self.call('/api/bec/analyze',{'rawEmail':'x'*(512*1024+1),'expectedDomain':'','gateway':''},'bec-analyze')[0],400)

    def test_unconfigured_and_denied_lookups_do_not_claim_zero_breaches(self):
        status,_,data=self.call('/api/bec/breach-check',{'email':'user@example.com'},'hibp-lookup');self.assertEqual(status,503);self.assertEqual(data['state'],'unconfigured');self.assertNotIn('count',data)
        self.server.integrations.update('hibp',{'apiKey':KEY,'previousRevision':None})
        with patch.object(self.server.hibp,'_request',side_effect=HIBPError('access-limited','Access denied.')):
            status,_,data=self.call('/api/bec/breach-check',{'email':'user@example.com'},'hibp-lookup')
        self.assertEqual(status,503);self.assertNotIn('count',data)

    def test_key_management_is_authenticated_and_status_only_returns_configuration(self):
        save={'apiKey':KEY,'previousRevision':None}
        self.assertEqual(self.call('/api/admin/integrations/hibp',save,'hibp-settings')[0],401)
        self.assertEqual(self.call('/api/admin/integrations/hibp/test',{},'hibp-test')[0],401)
        status,_,data=self.call('/api/admin/integrations/hibp',save,'hibp-settings',Cookie=self.cookie);self.assertEqual(status,200);self.assertTrue(data['hibp']['configured']);self.assertNotIn(KEY,json.dumps(data))
        with patch.object(self.server.hibp,'_request',return_value={'SubscriptionName':'Core','Rpm':10}):status,_,data=self.call('/api/admin/integrations/hibp/test',{},'hibp-test',Cookie=self.cookie)
        self.assertEqual(status,200);self.assertEqual(data['rpm'],10);self.assertNotIn(KEY,json.dumps(data))
        self.conn.request('GET','/api/bec/status',headers={'Cookie':self.cookie});response=self.conn.getresponse();self.assertEqual(json.loads(response.read()),{'hibpConfigured':True})
        self.conn.request('GET','/.provider-secrets.json');response=self.conn.getresponse();self.assertEqual(response.status,404);response.read()


if __name__=='__main__':unittest.main()
