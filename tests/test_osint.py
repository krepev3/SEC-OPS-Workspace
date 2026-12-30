from portal_test_support import sign_in_client
"""OSINT input boundaries, selected public APIs, provenance and HTTP contract."""
import http.client
import json
import tempfile
import threading
import unittest
import urllib.error
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from osint import BY_ID, DEFAULTS, OSINTLookup, LookupBusy, NoRedirect, SourceUnsupported, catalog, collect, fetch_json, search_url, validate
from portable_secops import PortableSecOpsHandler


def payload(kind='person', query='Grace Hopper', sources=None):
    return {'type': kind, 'query': query, 'sources': sources if sources is not None else DEFAULTS[kind]}


class OSINTTests(unittest.TestCase):
    def test_valid_names_and_public_identifiers_are_normalized(self):
        for kind, value, expected in [('person',' Grace   Hopper ','Grace Hopper'), ('person',"O’Reilly",'O’Reilly'),
                                     ('person','محمد علي','محمد علي'),('person','李 小龍','李 小龍'),
                                     ('username','@octocat','octocat'),('domain','EXAMPLE.com.','example.com'),
                                     ('domain','bücher.de','xn--bcher-kva.de'),('ip','2001:4860:4860::8888','2001:4860:4860::8888')]:
            self.assertEqual(validate(payload(kind,value))[1], expected)

    def test_private_addresses_urls_operators_and_bad_source_options_reject_before_collection(self):
        bad = [payload('person','name site:secret.test'),payload('person','https://example.com'),payload('person','A\nB'),
               payload('domain','http://example.com'),payload('domain','internal.local'),payload('domain','127.0.0.1'),
               payload('domain','host..com'),payload('domain','x.onion'),payload('domain','x.com:80'),payload('domain','x.com/path'),
               payload('ip','127.0.0.1'),payload('ip','10.1.2.3'),payload('ip','::1'),payload('ip','169.254.169.254'),
               payload('ip','224.0.0.1'),payload('ip','fe80::1%eth0'),payload('username','../../private'),
               payload(sources=[]),payload(sources=['wikipedia','wikipedia']),payload(sources=['dns']),payload(sources=['http://localhost']),
               {'type':'person','query':'Name','sources':['wikipedia'],'url':'http://localhost'}]
        with patch('osint.collect') as collect_mock:
            for value in bad:
                with self.subTest(value=value), self.assertRaises(ValueError): OSINTLookup().lookup(value)
            collect_mock.assert_not_called()

    def test_catalog_defaults_are_compatible_and_links_are_prepared_without_fetching(self):
        for kind, ids in DEFAULTS.items():
            self.assertEqual(validate(payload(kind,'8.8.8.8' if kind=='ip' else 'example.com' if kind=='domain' else 'Example'))[2], ids)
            self.assertTrue(all(kind in BY_ID[key]['types'] for key in ids))
        with patch('osint.fetch_json') as fetch:
            data = OSINTLookup().lookup(payload(sources=['google','linkedin','duckduckgo']))
            fetch.assert_not_called()
        self.assertEqual(data['sources'],[]);self.assertEqual(data['results'],[]);self.assertEqual(len(data['searches']),3)
        self.assertIn('site%3Alinkedin.com%2Fin',data['searches'][1]['url'])
        self.assertIn('%22Grace+Hopper%22',data['searches'][1]['url'])

    def test_wikipedia_and_wikidata_keep_short_candidates_and_build_source_urls(self):
        with patch('osint.fetch_json', return_value={'pages':[{'key':'Grace_Hopper','title':'<b>Grace Hopper</b>','description':'Computer scientist','extract':'not retained','thumbnail':{'url':'https://tracking.test/pixel'}}]}):
            row=collect('wikipedia','person','Grace Hopper')[0]
        self.assertEqual(row['title'],'Grace Hopper');self.assertEqual(row['url'],'https://en.wikipedia.org/wiki/Grace_Hopper')
        self.assertNotIn('extract',row);self.assertNotIn('thumbnail',row)
        with patch('osint.fetch_json', return_value={'search':[{'id':'Q11641','label':'Grace Hopper','description':'Computer scientist','url':'javascript:bad'},{'id':'../bad','label':'invalid'}]}):
            rows=collect('wikidata','person','Grace Hopper')
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['url'],'https://www.wikidata.org/wiki/Q11641')

    def test_github_public_profile_does_not_collect_contacts_or_location(self):
        data={'login':'octocat','name':'The Octocat','email':'private@example.test','location':'Do not retain','bio':'Do not retain','avatar_url':'https://tracking.test/image'}
        with patch('osint.fetch_json',return_value=data) as fetch:
            row=collect('github','username','octocat')[0]
        self.assertEqual(row['url'],'https://github.com/octocat');self.assertNotIn('private@example.test',json.dumps(row));self.assertNotIn('Do not retain',json.dumps(row))
        self.assertEqual(fetch.call_args.args[0],'https://api.github.com/users/octocat')
        with patch('osint.fetch_json') as fetch,self.assertRaises(SourceUnsupported): collect('github','username','some_user')
        fetch.assert_not_called()

    def test_dns_reads_public_records_through_fixed_resolver_and_never_visits_target(self):
        def response(url):
            if 'type=AAAA' in url:return {'Status':0,'Answer':[{'type':28,'data':'2606:4700::1'}]}
            if 'type=MX' in url:return {'Status':0,'Answer':[{'type':15,'data':'10 mx.example.com.'}]}
            return {'Status':0,'Answer':[{'type':1,'data':'1.1.1.1'},{'type':5,'data':'ignored'}]}
        with patch('osint.fetch_json',side_effect=response) as fetch: rows=collect('dns','domain','example.com')
        self.assertEqual({row['recordType'] for row in rows},{'A','AAAA','MX'})
        self.assertTrue(all(call.args[0].startswith('https://dns.google/resolve?') for call in fetch.call_args_list))
        self.assertTrue(all('edns_client_subnet=0.0.0.0%2F0' in call.args[0] for call in fetch.call_args_list))
        with patch('osint.fetch_json',return_value={'Status':2}),self.assertRaises(ValueError):collect('dns','domain','example.com')

    def test_ripe_context_is_network_routing_not_a_person_location(self):
        with patch('osint.fetch_json',return_value={'status':'ok','data':{'prefix':'8.8.8.0/24','asns':['15169']}}):row=collect('ripe','ip','8.8.8.8')[0]
        self.assertIn('AS15169',row['description']);self.assertNotIn('location',row)
        with patch('osint.fetch_json',return_value={'status':'ok','data':{'prefix':'1.1.1.0/24','asns':[]}}),self.assertRaises(ValueError):collect('ripe','ip','8.8.8.8')

    def test_partial_failure_and_empty_are_different_and_other_sources_still_return(self):
        def one(key,kind,query):
            if key=='wikipedia':raise urllib.error.HTTPError('https://en.wikipedia.org',429,'limit',{},None)
            if key=='wikidata':return []
            return [{'id':'1','title':'Account','description':'Candidate','url':'https://github.com/example','source':'GitHub','sourceId':'github'}]
        with patch('osint.collect',side_effect=one):data=OSINTLookup().lookup(payload(sources=['wikipedia','wikidata','github','google']))
        self.assertTrue(data['partial']);self.assertEqual([row['state'] for row in data['sources']],['rate-limited','empty','ready'])
        self.assertIsNone(data['sources'][0]['count']);self.assertEqual(data['sources'][1]['count'],0)
        self.assertEqual(len(data['results']),1);self.assertIn('collectedAt',data['results'][0])

    def test_exact_username_404_is_empty_and_unsupported_format_is_not_a_claim_of_absence(self):
        with patch('osint.fetch_json',side_effect=urllib.error.HTTPError('https://api.github.com',404,'missing',{},None)):
            data=OSINTLookup().lookup(payload('username','octocat',['github']))
        self.assertEqual(data['sources'][0]['state'],'empty')
        data=OSINTLookup().lookup(payload('username','some_user',['github']))
        self.assertEqual(data['sources'][0]['state'],'unsupported');self.assertIsNone(data['sources'][0]['count'])

    def test_unexpected_responses_are_unavailable_not_empty(self):
        with patch('osint.fetch_json',return_value={'error':'not a successful search'}):data=OSINTLookup().lookup(payload(sources=['wikipedia','wikidata']))
        self.assertTrue(all(row['state']=='unavailable' for row in data['sources']))
        self.assertTrue(all(row['count'] is None for row in data['sources']))

    def test_fixed_destination_transport_rejects_urls_and_redirects_before_network(self):
        with patch('osint.urllib.request.build_opener') as opener:
            for url in ['http://api.github.com/users/name','https://api.github.com.evil.test/','https://localhost/','https://127.0.0.1/', 'https://api.github.com:444/', 'https://user@api.github.com/']:
                with self.subTest(url=url),self.assertRaises(ValueError):fetch_json(url)
            opener.assert_not_called()
        with self.assertRaises(OSError):NoRedirect().redirect_request(None,None,302,'redirect',{},'http://127.0.0.1/')

    def test_response_limit_and_json_shape_are_bounded(self):
        class Response:
            def __init__(self,body):self.body=body
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,limit):return self.body[:limit]
        for body in [b'x'*(2*1024*1024+1),b'[]',b'invalid']:
            with patch('osint.urllib.request.build_opener') as opener:
                opener.return_value.open.return_value=Response(body)
                with self.assertRaises(ValueError):fetch_json('https://api.github.com/users/example')

    def test_lookup_concurrency_limit_is_released_after_failures(self):
        owner=OSINTLookup()
        for _ in range(3):owner.slots.acquire()
        with self.assertRaises(LookupBusy):owner.lookup(payload(sources=['google']))
        for _ in range(3):owner.slots.release()
        with patch('osint.collect',side_effect=OSError):owner.lookup(payload(sources=['wikipedia']))
        self.assertEqual(owner.lookup(payload(sources=['google']))['results'],[])


class OSINTHTTPTests(unittest.TestCase):
    def test_post_origin_header_validation_size_and_no_query_in_request_url(self):
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
        with tempfile.TemporaryDirectory() as temp:
            server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=temp));server.osint=OSINTLookup()
            threading.Thread(target=server.serve_forever,daemon=True).start()
            self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
            conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3);self.addCleanup(conn.close)
            sign_in_client(self, server, conn)
            valid={'Content-Type':'application/json','X-SECOPS-Action':'osint-lookup','Origin':f'http://127.0.0.1:{server.server_port}'}
            cases=[(valid,200),({**valid,'Origin':'https://other.test'},403),({**valid,'Sec-Fetch-Site':'cross-site'},403),
                   ({key:value for key,value in valid.items() if key!='X-SECOPS-Action'},403),({**valid,'Content-Type':'text/plain'},415)]
            for headers,status in cases:
                conn.request('POST','/api/osint/lookup',json.dumps(payload(sources=['google'])),headers)
                response=conn.getresponse();self.assertEqual(response.status,status)
                if status==200:self.assertEqual(response.getheader('Cache-Control'),'no-store');self.assertEqual(json.loads(response.read())['query'],'Grace Hopper')
                else:response.read()
            conn.request('POST','/api/osint/lookup','x'*8193,valid);response=conn.getresponse();self.assertEqual(response.status,413);response.read()
            conn.request('GET','/api/osint/sources');response=conn.getresponse();self.assertEqual(response.status,200);self.assertEqual(len(json.loads(response.read())['types']),5)
            conn.request('GET','/api/osint/sources',headers={'Sec-Fetch-Site':'cross-site'});response=conn.getresponse();self.assertEqual(response.status,403);response.read()
            conn.request('GET','/api/osint/lookup?query=not-a-get-api');response=conn.getresponse();self.assertEqual(response.status,404);response.read()


if __name__=='__main__':unittest.main()
