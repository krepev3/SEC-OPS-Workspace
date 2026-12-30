from portal_test_support import sign_in_client
"""Headline consolidation, evidence boundaries, bounded workers and HTTP contract."""
import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime,timezone,timedelta
from email.utils import format_datetime
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from headline_search import HeadlineSearch,google_news,query,RESULT_LIMITS,MAX_TOPICS
from intel_status import IntelStatus
from portable_secops import PortableSecOpsHandler

NOW=datetime.now(timezone.utc).isoformat();CVE='CVE-2026-11111';OTHER='CVE-2026-22222'


def news(title='Alpha2Shell vulnerability',url='https://publisher.test/story',cves=None):
    return {'kind':'news','title':title,'url':url,'source':'Research Desk','published':NOW,'cves':cves if cves is not None else [CVE]}


def rss(title='Alpha2Shell CVE-2026-11111 - Research Desk',link='https://news.google.com/rss/articles/example',date=None):
    return f'<rss><channel><item><title>{title}</title><link>{link}</link><pubDate>{date or format_datetime(datetime.now(timezone.utc))}</pubDate><description>Public headline</description><source url="https://publisher.test">Research Desk</source></item></channel></rss>'.encode()


class HeadlineSearchTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name);self.owner=IntelStatus(self.root);self.search=HeadlineSearch(self.owner)

    def record(self,key,data):self.owner.records[key]={'data':data,'fetchedAt':NOW}

    def test_query_normalization_and_bad_values_reject_before_work(self):
        self.assertEqual(query('  PHP2Shell  '),'PHP2Shell')
        with patch('headline_search.threading.Thread') as worker:
            for value in ['', 'a', 'x'*161,'Alpha\nShell',None,{},'!!']:
                with self.subTest(value=value),self.assertRaises(ValueError):self.search.snapshot(value)
            with self.assertRaises(ValueError):self.search.snapshot('Alpha',refresh='yes')
            worker.assert_not_called()

    def test_public_rss_is_headlines_only_and_invalid_links_dates_and_declarations_reject(self):
        row=google_news(rss())[0]
        self.assertEqual(row['source'],'Research Desk');self.assertEqual(row['title'],'Alpha2Shell CVE-2026-11111')
        self.assertEqual(row['cves'],[CVE]);self.assertTrue(row['aggregated']);self.assertNotIn('body',row)
        self.assertEqual(google_news(rss(link='http://bad.test/')),[])
        self.assertEqual(google_news(rss(date='not a date')),[])
        self.assertEqual(google_news(rss(date=format_datetime(datetime.now(timezone.utc)+timedelta(days=1)))),[])
        for body in [b'<!DOCTYPE rss><rss/>',b'<html/>',b'x'*(4*1024*1024+1)]:
            with self.assertRaises(ValueError):google_news(body)

    def test_one_hop_correlation_does_not_expand_through_unrelated_advisory_cves(self):
        self.record('threat-news-v1',{'stories':[news()]})
        self.record('advisories-2026-12',{'entries':[{'title':'Shared product update','url':'https://vendor.test/fix','source':'Vendor','published':NOW,'cves':[CVE,OTHER]}]})
        self.record('news',{'stories':[news('Unrelated Beta report','https://publisher.test/beta',[OTHER])]})
        data=self.search.consolidate('Alpha2Shell',{})
        self.assertEqual(data['cves'],[CVE]);self.assertEqual(data['counts']['advisories'],1);self.assertEqual(data['counts']['news'],1)
        self.assertNotIn(OTHER,[row.get('cve') for row in data['results']])
        advisory=next(row for row in data['results'] if row['kind']=='advisory');self.assertEqual(advisory['matchedCves'],[CVE])

    def test_duplicate_publisher_headlines_merge_and_keep_original_and_aggregator_links(self):
        self.record('news',{'stories':[news()]});self.record('threat-news-v1',{'stories':[news()]})
        external={'news':[{**news(url='https://news.google.com/rss/articles/example'),'aggregated':True,'via':'Google News search'}]}
        data=self.search.consolidate('Alpha2Shell',external)
        self.assertEqual(data['counts']['news'],1)
        row=next(row for row in data['results'] if row['kind']=='news');self.assertEqual(row['url'],'https://publisher.test/story');self.assertEqual(len(row['links']),2)

    def test_cve_groups_merge_records_and_keep_ratings_with_their_sources_and_kev_dates(self):
        self.record('news',{'stories':[news()]})
        self.record('nvd-2026-12',{'entries':[{'cve':CVE,'description':'NVD description','score':9.1,'products':['Example · Product'],'published':NOW,'url':'https://nvd.nist.gov/vuln/detail/'+CVE}]})
        self.record('kev',{'entries':[{'cveID':CVE,'vulnerabilityName':'Example weakness','shortDescription':'KEV description','dateAdded':'2026-12-01','dueDate':'2026-12-20','vendorProject':'Example','product':'Product'}]})
        external={'cves':[{'cve':CVE,'cves':[CVE],'title':'CNA title','description':'CNA description','score':9.8,'products':['Example · Product'],'published':NOW,'source':'CVE Program / publishing CNA','url':'https://www.cve.org/CVERecord?id='+CVE}]}
        data=self.search.consolidate('Alpha2Shell',external)
        self.assertEqual(data['counts']['cves'],1);self.assertEqual(data['counts']['kev'],1)
        cve=next(row for row in data['results'] if row['kind']=='cve');self.assertEqual(cve['description'],'CNA description');self.assertEqual(cve['score'],9.8);self.assertEqual(len(cve['ratings']),2);self.assertEqual(cve['kev']['dateAdded'],'2026-12-01');self.assertTrue(cve['evidence'])
        self.assertTrue(next(row for row in data['results'] if row['kind']=='news')['urgent'])

    def test_reused_headline_on_a_different_publication_date_remains_separate(self):
        older={**news(url='https://publisher.test/older'), 'published':(datetime.now(timezone.utc)-timedelta(days=10)).isoformat()}
        self.record('news',{'stories':[news(),older]})
        self.assertEqual(self.search.consolidate('Alpha2Shell',{})['counts']['news'],2)

    def test_unavailable_kev_is_distinct_from_not_listed_in_collected_catalogue(self):
        self.assertEqual(self.search.consolidate(CVE,{})['results'][0]['kevStatus'],'unavailable')
        self.record('kev',{'entries':[{'cveID':OTHER,'dateAdded':'2026-12-01'}]});self.search.index_at=0
        self.assertEqual(self.search.consolidate(CVE,{})['results'][0]['kevStatus'],'not-listed-in-collected-catalogue')

    def test_direct_matches_search_monthly_archive_products_and_description(self):
        self.record('advisories-2026-10',{'entries':[{'title':'Security notice','url':'https://vendor.test/item','source':'Vendor','products':['Cisco · ISE'],'cves':[CVE]}]})
        self.record('nvd-2026-10',{'entries':[{'cve':CVE,'url':'https://nvd.nist.gov/vuln/detail/'+CVE,'description':'A Cisco ISE issue','score':8.8}]})
        data=self.search.consolidate('Cisco ISE',{})
        self.assertEqual(data['counts']['advisories'],1);self.assertEqual(data['counts']['cves'],1)

    def test_broad_result_sets_are_bounded_without_fake_complete_counts(self):
        self.record('news',{'stories':[news(f'Alpha2Shell report {i}',f'https://publisher.test/{i}',[f'CVE-2026-{10000+i}']) for i in range(160)]})
        data=self.search.consolidate('Alpha2Shell',{})
        self.assertEqual(data['counts']['news'],120);self.assertEqual(data['counts']['cves'],100);self.assertEqual(data['coverage']['matchedTotals']['news'],160);self.assertEqual(len(data['results']),220)
        self.assertEqual(data['coverage']['limits'],RESULT_LIMITS)

    def test_repeated_queries_share_work_and_concurrent_topics_and_cache_are_bounded(self):
        with patch('headline_search.threading.Thread') as worker:
            first=self.search.snapshot('Alpha2Shell');self.search.snapshot('alpha2shell');self.search.snapshot('BetaShell');third=self.search.snapshot('GammaShell')
            self.assertEqual(worker.call_count,2);self.assertTrue(first['updating']);self.assertEqual(third['phase'],'waiting')
            with self.search.lock:
                for entry in self.search.topics.values():entry['running']=False;entry['updated']=time_value=10**30
            for i in range(45):
                self.search.snapshot('Topic '+str(i))
                for entry in self.search.topics.values():entry['running']=False;entry['updated']=10**30
            self.assertLessEqual(len(self.search.topics),MAX_TOPICS)

    def test_background_collection_enriches_exact_cves_and_rejects_mismatched_registry_ids(self):
        key='alpha2shell';self.search.topics[key]={'data':{},'running':True,'updated':0}
        self.owner.nvd_request=lambda args:{'vulnerabilities':[],'totalResults':0}
        def fetch(url,**kwargs):
            if 'news.google.com' in url:return rss()
            return json.dumps({'cveMetadata':{'cveId':CVE,'state':'PUBLISHED','datePublished':NOW},'containers':{'cna':{'title':'Alpha weakness','descriptions':[{'lang':'en','value':'A public vulnerability description.'}],'affected':[{'vendor':'Example','product':'Product'}]}}}).encode()
        with patch('headline_search.fetch_bytes',side_effect=fetch):self.search._load(key,'Alpha2Shell')
        data=self.search.topics[key]['data'];self.assertEqual(data['phase'],'complete');self.assertFalse(self.search.topics[key]['running']);self.assertEqual(data['cves'][0]['cve'],CVE);self.assertEqual(data['enrichment']['requested'],[CVE])
        self.assertEqual(data['sources'][0]['state'],'ready')
        with patch('headline_search.fetch_bytes',side_effect=lambda url,**kwargs:rss() if 'news.google.com' in url else json.dumps({'cveMetadata':{'cveId':OTHER}}).encode()):self.search._load(key,'Alpha2Shell')
        self.assertEqual(self.search.topics[key]['data']['sources'][-1]['state'],'cached')

    def test_failed_sources_keep_previous_data_and_failure_does_not_mean_no_results(self):
        key='alpha';self.search.topics[key]={'data':{'news':[news()],'sources':[{'id':'google-news','fetchedAt':NOW}]},'running':True,'updated':0}
        self.owner.nvd_request=lambda args:(_ for _ in ()).throw(OSError())
        with patch('headline_search.fetch_bytes',side_effect=OSError):self.search._load(key,'Alpha')
        data=self.search.topics[key]['data'];self.assertEqual(data['sources'][0]['state'],'cached');self.assertEqual(data['sources'][0]['fetchedAt'],NOW);self.assertEqual(len(data['news']),1)
        self.assertEqual(data['sources'][1]['state'],'unavailable')

    def test_http_contract_origin_header_validation_and_no_get_search(self):
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=str(self.root)));server.headline_search=self.search
        threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3);self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        headers={'Origin':f'http://127.0.0.1:{server.server_port}','Content-Type':'application/json','X-SECOPS-Action':'intelligence-search'}
        self.search.topics['alpha2shell']={'data':{},'running':False,'updated':10**30,'attempt':0}
        for change,body,status in [({}, {'query':'Alpha2Shell'},200),({'Origin':'https://other.test'},{'query':'Alpha'},403),({'X-SECOPS-Action':''},{'query':'Alpha'},403),({'Content-Type':'text/plain'},{'query':'Alpha'},415),({}, {'query':'a'},400),({}, {'query':'Alpha','url':'http://127.0.0.1'},400),({}, {'query':'Alpha','refresh':'yes'},400)]:
            connection.request('POST','/api/intelligence-search',json.dumps(body),headers|change);response=connection.getresponse();self.assertEqual(response.status,status)
            if status==200:self.assertEqual(response.getheader('Cache-Control'),'no-store');self.assertEqual(json.loads(response.read())['query'],'Alpha2Shell')
            else:response.read()
        connection.request('GET','/api/intelligence-search?query=Alpha');response=connection.getresponse();self.assertEqual(response.status,404);response.read()


if __name__=='__main__':unittest.main()
