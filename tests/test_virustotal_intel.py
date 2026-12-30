"""VirusTotal report boundaries, key isolation, cache/quota semantics and HTTP access."""
import base64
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
from integration_settings import IntegrationSettings, IntegrationConflict
from portable_secops import PortableSecOpsHandler
from virustotal_intel import VirusTotalClient, VirusTotalError, NoRedirect, TEST_HASH, validate

KEY='9'*64
ATTRS={'last_analysis_stats':{'malicious':2,'suspicious':1,'harmless':40,'undetected':30,'timeout':1},'last_analysis_date':1796774400,'reputation':-10,'tags':['phishing'],'categories':{'Vendor':'phishing'},'last_analysis_results':{'NoOpinion':{'category':'undetected','result':None},'FlaggedEngine':{'engine_name':'Flagged Engine','category':'malicious','result':'phishing'}},'html':'<script>private</script>','last_http_response_cookies':{'session':'private-token'},'whois':'contact private@example.com','url':'https://example.com/private?token=private-token'}

def report(kind='domain',value='example.com',attrs=None):
    return {'data':{'type':kind,'id':value,'attributes':attrs if attrs is not None else ATTRS},'links':{'self':'https://malicious.invalid/ignore'}}


class VirusTotalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.settings=IntegrationSettings(Path(self.temp.name));self.settings.update('virustotal',{'apiKey':KEY,'previousRevision':None});self.client=VirusTotalClient(self.settings)

    def test_validation_builds_only_report_paths_and_handles_url_identifiers(self):
        for value in ['A'*32,'B'*40,'C'*64]:
            self.assertEqual(validate({'type':'hash','indicator':value}),('hash',value.lower(),'/files/'+value.lower()))
        self.assertEqual(validate({'type':'domain','indicator':'Example.COM.'}),('domain','example.com','/domains/example.com'))
        self.assertEqual(validate({'type':'ip','indicator':'2606:4700:4700::1111'}),('ip','2606:4700:4700::1111','/ip_addresses/2606:4700:4700::1111'))
        kind,value,path=validate({'type':'url','indicator':'https://example.com/a?token=example#fragment'})
        self.assertEqual(value,'https://example.com/a?token=example');self.assertNotIn('=',path)
        suffix=path.split('/')[-1];self.assertEqual(base64.urlsafe_b64decode(suffix+'='*((-len(suffix))%4)).decode(),value)

    def test_private_hosts_credential_urls_operators_and_malformed_inputs_do_not_reach_provider(self):
        cases=[('hash','a'*63),('hash','not-hash'),('domain','localhost'),('domain','test.internal'),('domain','example.com/extra'),('ip','127.0.0.1'),('ip','10.0.0.1'),('ip','::1'),('url','file:///tmp/secrets'),('url','https://user:password@example.com/'),('url','http://169.254.169.254/latest/meta-data'),('url','https://example.com:99999/'),('url','https://localhost/'),('url','https://private.internal/'),('url','https://example.com/\nHeader: bad'),('url','https://example.com/\\evil'),('url','https://example.com/'+('a'*2048))]
        with patch.object(self.client,'_request') as request:
            for kind,value in cases:
                with self.subTest(kind=kind,value=value[:60]),self.assertRaises(ValueError):self.client.lookup({'type':kind,'indicator':value})
            request.assert_not_called()
        for payload in [{},{'type':'person','indicator':'Name'},{'type':'hash','indicator':None},{'type':'url','indicator':'https://example.com','extra':True}]:
            with self.assertRaises(ValueError):validate(payload)

    def test_existing_provider_credentials_are_preserved_and_legacy_files_are_not_rewritten(self):
        self.settings.update('shodan',{'apiKey':'existing_shodan_key_12345','previousRevision':None});self.settings.update('hibp',{'apiKey':'a'*32,'previousRevision':None})
        data=json.loads(self.settings.path.read_text());previous={name:data[name] for name in ['shodan','hibp']}
        for key in ['b'*64,None]:
            self.settings.update('virustotal',{'apiKey':key,'previousRevision':self.settings.snapshot()['virustotal']['revision']})
            current=json.loads(self.settings.path.read_text());self.assertEqual({name:current[name] for name in ['shodan','hibp']},previous)
        self.assertNotIn(KEY,json.dumps(self.settings.snapshot()));self.assertEqual(self.settings.path.stat().st_mode&0o777,0o600);self.assertNotIn(self.settings.path,project_files(self.settings.path.parent))
        self.settings.path.write_text(json.dumps({'schema':1,**previous}));before=self.settings.path.read_bytes()
        self.assertFalse(self.settings.snapshot()['virustotal']['configured']);self.assertEqual(before,self.settings.path.read_bytes())

    def test_bad_keys_and_conflicting_writes_leave_previous_configuration_intact(self):
        before=self.settings.path.read_bytes()
        for key in ['b'*63,'x'*64,'a'*64+'\nHeader: bad',123]:
            with self.assertRaises(ValueError):self.settings.update('virustotal',{'apiKey':key,'previousRevision':self.settings.snapshot()['virustotal']['revision']})
        with self.assertRaises(IntegrationConflict):self.settings.update('virustotal',{'apiKey':None,'previousRevision':None})
        self.assertEqual(before,self.settings.path.read_bytes())

    def test_report_metadata_engine_labels_and_dates_are_whitelisted(self):
        with patch.object(self.client,'_request',return_value=report()) as request:data=self.client.lookup({'type':'domain','indicator':'example.com'})
        self.assertEqual(request.call_args.args,('/domains/example.com',KEY));self.assertEqual(data['stats']['malicious'],2);self.assertIsNone(data['stats']['failure'])
        self.assertEqual(data['engines'][0]['category'],'malicious');self.assertEqual(data['engines'][1]['category'],'undetected');self.assertIn('not a conclusive verdict',data['notice'])
        self.assertIsNotNone(data['analysisAt']);self.assertNotEqual(data['checkedAt'],data['analysisAt']);self.assertEqual(data['sourceUrl'],'https://www.virustotal.com/gui/domain/example.com/detection')
        for value in [KEY,'private-token','private@example.com','<script>','last_http_response','malicious.invalid']:
            self.assertNotIn(value,json.dumps(data))

    def test_url_query_and_path_are_sent_only_to_provider_and_omitted_from_returned_report(self):
        url='https://example.com/private-path?token=private-token#private-fragment'
        with patch.object(self.client,'_request',return_value=report('url','a'*64)) as request:data=self.client.lookup({'type':'url','indicator':url})
        self.assertTrue(request.call_args.args[0].startswith('/urls/'));self.assertEqual(data['indicator'],'hxxps://example[.]com/…')
        for value in ['private-token','private-path','private-fragment']:self.assertNotIn(value,json.dumps(data))
        self.assertNotIn('https://example.com',json.dumps(data));self.assertEqual(data['sourceUrl'],'https://www.virustotal.com/gui/url/'+('a'*64)+'/detection')

    def test_file_reports_support_all_hash_lengths_and_never_return_sample_content(self):
        attrs={**ATTRS,'sha256':TEST_HASH,'sha1':'b'*40,'md5':'c'*32,'size':0,'type_description':'empty','names':['private-filename'],'download_url':'https://evil.example/sample'}
        for query in [TEST_HASH,'b'*40,'c'*32]:
            with patch.object(self.client,'_request',return_value=report('file',TEST_HASH,attrs)):
                data=self.client.lookup({'type':'hash','indicator':query})
            self.assertEqual(data['metadata']['hashes']['sha256'],TEST_HASH);self.assertEqual(data['metadata']['size'],0)
            self.assertNotIn('private-filename',json.dumps(data));self.assertNotIn('download_url',json.dumps(data))

    def test_missing_stats_are_unknown_and_missing_report_is_not_zero_detections(self):
        with patch.object(self.client,'_request',return_value=report(attrs={})):
            data=self.client.lookup({'type':'domain','indicator':'example.com'})
        self.assertEqual(data['state'],'ready');self.assertTrue(all(value is None for value in data['stats'].values()));self.assertIsNone(data['analysisAt'])
        self.client.cache.clear()
        with patch.object(self.client,'_request',return_value=None):data=self.client.lookup({'type':'domain','indicator':'example.com'})
        self.assertEqual(data['state'],'not-found');self.assertIsNone(data['stats']);self.assertIsNone(data['enginesReported'])

    def test_unexpected_object_types_ids_and_hashes_fail_as_provider_errors(self):
        cases=[({},'domain','example.com'),(report('file','a'*64),'domain','example.com'),(report(value='different.com'),'domain','example.com'),(report('file','a'*64,{'sha256':'b'*64}),'hash','a'*64),(report('file','a'*64,{'md5':123}),'hash','c'*32),(report('url','bad-id'),'url','https://example.com/'),(report('ip_address','127.0.0.1'),'ip','8.8.8.8')]
        for payload,kind,query in cases:
            self.client.cache.clear()
            with patch.object(self.client,'_request',return_value=payload),self.subTest(kind=kind),self.assertRaises(VirusTotalError):self.client.lookup({'type':kind,'indicator':query})

    def test_memory_cache_uses_hash_key_avoids_quota_and_invalidates_on_rotation_removal(self):
        with patch.object(self.client,'_request',return_value=report()) as request:
            first=self.client.lookup({'type':'domain','indicator':'example.com'});second=self.client.lookup({'type':'domain','indicator':'EXAMPLE.COM'})
            self.assertFalse(first['cached']);self.assertTrue(second['cached']);self.assertEqual(request.call_count,1)
            self.assertTrue(all(len(key)==64 for key in self.client.cache));second['stats']['malicious']=999
            self.assertEqual(self.client.lookup({'type':'domain','indicator':'example.com'})['stats']['malicious'],2)
            self.settings.update('virustotal',{'apiKey':'c'*64,'previousRevision':self.settings.snapshot()['virustotal']['revision']});self.client.lookup({'type':'domain','indicator':'example.com'});self.assertEqual(request.call_count,2)
            self.settings.update('virustotal',{'apiKey':None,'previousRevision':self.settings.snapshot()['virustotal']['revision']})
            with self.assertRaises(VirusTotalError) as raised:self.client.lookup({'type':'domain','indicator':'example.com'})
            self.assertEqual(raised.exception.state,'unconfigured');self.assertFalse(self.client.cache)

    def test_connection_test_reads_known_empty_file_report_and_never_claims_plan_or_quotas(self):
        with patch.object(self.client,'_request',return_value=report('file',TEST_HASH,{'sha256':TEST_HASH})) as request:
            data=self.client.test_connection();self.client.test_connection()
        self.assertTrue(data['connected']);self.assertNotIn('plan',data);self.assertNotIn('quota',data);self.assertEqual(request.call_count,1);self.assertEqual(request.call_args.args[0],'/files/'+TEST_HASH)
        self.client.cache.clear()
        with patch.object(self.client,'_request',return_value=None),self.assertRaises(VirusTotalError):self.client.test_connection()

    def test_transport_fixed_https_get_key_header_response_limits_and_redacted_errors(self):
        class Response:
            def __init__(self,raw):self.raw=raw
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,limit):return self.raw[:limit]
        with patch('virustotal_intel.urllib.request.build_opener') as opener:
            opener.return_value.open.return_value=Response(json.dumps(report()).encode());self.client.lookup({'type':'domain','indicator':'example.com'})
            req=opener.return_value.open.call_args.args[0];parsed=urllib.parse.urlsplit(req.full_url)
            self.assertEqual(parsed.scheme,'https');self.assertEqual(parsed.hostname,'www.virustotal.com');self.assertEqual(req.get_method(),'GET');self.assertEqual(req.get_header('X-apikey'),KEY);self.assertNotIn(KEY,req.full_url)
            for code,state in [(401,'access-limited'),(403,'access-limited'),(429,'rate-limited'),(500,'unavailable')]:
                self.client.next_request=0;error=urllib.error.HTTPError(req.full_url,code,KEY,{'Retry-After':'17'},io.BytesIO(KEY.encode()));opener.return_value.open.side_effect=error
                with self.subTest(code=code),self.assertRaises(VirusTotalError) as raised:self.client._request('/domains/example.com',KEY)
                self.assertEqual(raised.exception.state,state);self.assertNotIn(KEY,str(raised.exception));self.assertTrue(error.fp.closed)
                if code==429:self.assertEqual(raised.exception.retry_after,17)
            self.client.next_request=0;opener.return_value.open.side_effect=RuntimeError('key='+KEY)
            with self.assertRaises(VirusTotalError) as raised:self.client._request('/domains/example.com',KEY)
            self.assertNotIn(KEY,str(raised.exception))
            opener.return_value.open.side_effect=None
            for raw in [b'[]',b'invalid',b'x'*(2*1024*1024+1),b'{"error":"'+KEY.encode()+b'"}']:
                self.client.next_request=0;opener.return_value.open.return_value=Response(raw)
                with self.assertRaises(VirusTotalError):self.client._request('/domains/example.com',KEY)
            for path in ['/files','/urls','/files/'+TEST_HASH+'/analyse','https://localhost/','/domains/example.com?key='+KEY]:
                with self.assertRaises(VirusTotalError):self.client._request(path,KEY)
        with self.assertRaises(VirusTotalError):NoRedirect().redirect_request(None,None,302,'',{},'http://127.0.0.1/')

    def test_provider_404_is_not_found_and_local_rate_limit_does_not_contact_network(self):
        with patch('virustotal_intel.urllib.request.build_opener') as opener:
            opener.return_value.open.side_effect=urllib.error.HTTPError('https://www.virustotal.com/api/v3/domains/example.com',404,'',{},io.BytesIO())
            self.assertIsNone(self.client._request('/domains/example.com',KEY));opener.reset_mock()
            self.client.next_request=time.monotonic()+16
            with self.assertRaises(VirusTotalError) as raised:self.client._request('/domains/example.com',KEY)
            self.assertEqual(raised.exception.state,'rate-limited');opener.assert_not_called()
        self.client.lock.acquire()
        try:
            with self.assertRaises(VirusTotalError):self.client.lookup({'type':'domain','indicator':'example.com'})
        finally:self.client.lock.release()


class VirusTotalHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);root=Path(self.temp.name)
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
        self.server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=str(root)));self.server.integrations=IntegrationSettings(root);self.server.virustotal=VirusTotalClient(self.server.integrations);self.server.admin_auth=AdminAuth(root)
        self.server.admin_auth.set_password('test-admin-password-123456');token,_=self.server.admin_auth.login('test-admin-password-123456','127.0.0.1');self.cookie='secops-admin-local='+token
        threading.Thread(target=self.server.serve_forever,daemon=True).start();self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
        self.conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3);self.addCleanup(self.conn.close);self.origin=f'http://127.0.0.1:{self.server.server_port}'

    def call(self,path,payload,action,**changes):
        headers={'Origin':self.origin,'Content-Type':'application/json','X-SECOPS-Action':action,**({'Cookie':self.cookie} if not path.startswith('/api/admin/') else {}),**changes};self.conn.request('POST',path,json.dumps(payload),headers);r=self.conn.getresponse();return r.status,r,json.loads(r.read())

    def test_status_and_lookup_have_no_store_and_unconfigured_is_not_zero_results(self):
        self.conn.request('GET','/api/virustotal/status',headers={'Cookie':self.cookie});r=self.conn.getresponse();self.assertEqual(r.getheader('Cache-Control'),'no-store');self.assertEqual(json.loads(r.read()),{'configured':False})
        status,_,data=self.call('/api/virustotal/lookup',{'type':'domain','indicator':'example.com'},'virustotal-lookup');self.assertEqual(status,503);self.assertEqual(data['state'],'unconfigured');self.assertNotIn('stats',data)
        self.server.integrations.update('virustotal',{'apiKey':KEY,'previousRevision':None})
        with patch.object(self.server.virustotal,'_request',return_value=report()):status,r,data=self.call('/api/virustotal/lookup',{'type':'domain','indicator':'example.com'},'virustotal-lookup')
        self.assertEqual(status,200);self.assertEqual(r.getheader('Cache-Control'),'no-store');self.assertNotIn(KEY,json.dumps(data))

    def test_origin_json_action_and_body_limits(self):
        for changes,expected in [({'Origin':'https://other.test'},403),({'Sec-Fetch-Site':'cross-site'},403),({'X-SECOPS-Action':'wrong'},403),({'Content-Type':'text/plain'},415)]:
            self.assertEqual(self.call('/api/virustotal/lookup',{'type':'domain','indicator':'example.com'},'virustotal-lookup',**changes)[0],expected)
        self.assertEqual(self.call('/api/virustotal/lookup',{'type':'url','indicator':'x'*16384},'virustotal-lookup')[0],413)
        self.assertEqual(self.call('/api/virustotal/lookup',{},'virustotal-lookup')[0],400)
        self.conn.request('GET','/api/virustotal/status',headers={'Cookie':self.cookie,'Sec-Fetch-Site':'cross-site'});r=self.conn.getresponse();self.assertEqual(r.status,403);r.read()

    def test_key_management_requires_admin_and_hides_key_in_all_responses(self):
        body={'apiKey':KEY,'previousRevision':None}
        self.assertEqual(self.call('/api/admin/integrations/virustotal',body,'virustotal-settings')[0],401)
        self.assertEqual(self.call('/api/admin/integrations/virustotal/test',{},'virustotal-test')[0],401)
        status,_,data=self.call('/api/admin/integrations/virustotal',body,'virustotal-settings',Cookie=self.cookie);self.assertEqual(status,200);self.assertTrue(data['virustotal']['configured']);self.assertNotIn(KEY,json.dumps(data))
        with patch.object(self.server.virustotal,'_request',return_value=report('file',TEST_HASH,{'sha256':TEST_HASH})):status,_,data=self.call('/api/admin/integrations/virustotal/test',{},'virustotal-test',Cookie=self.cookie)
        self.assertEqual(status,200);self.assertTrue(data['connected']);self.assertNotIn(KEY,json.dumps(data))
        self.conn.request('GET','/.provider-secrets.json');r=self.conn.getresponse();self.assertEqual(r.status,404);r.read()


if __name__=='__main__':unittest.main()
