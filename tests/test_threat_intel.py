from portal_test_support import sign_in_client
"""Evidence boundaries, public feed parsing, cache retention, and the threat API."""
import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime,timedelta,timezone
from email.utils import format_datetime
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock,patch

from intel_status import IntelStatus
from portable_secops import PortableSecOpsHandler
from threat_intel import ACTOR_KEY,NEWS_KEY,FEEDS,normalize_attack,normalize_feed,safe_url

NOW=datetime.now(timezone.utc)

def ref(identifier,url=None):
    return {'source_name':'mitre-attack','external_id':identifier,'url':url or 'https://attack.mitre.org/'}

def bundle():
    return {'type':'bundle','objects':[
        {'id':'group-1','type':'intrusion-set','name':'APT28','aliases':['APT28','Fancy Bear'],'description':'Documented group background.','modified':'2026-01-01T00:00:00Z','external_references':[ref('G0007')]},
        {'id':'group-2','type':'intrusion-set','name':'Cloud','aliases':['Cloud'],'description':'A broad alias.','external_references':[ref('G0099')]},
        {'id':'group-revoked','type':'intrusion-set','name':'Retired actor','revoked':True,'external_references':[ref('G9999')]},
        {'id':'tech-1','type':'attack-pattern','name':'Exploit Public-Facing Application','external_references':[ref('T1190')],'x_mitre_platforms':['Linux','Windows'],'kill_chain_phases':[{'kill_chain_name':'mitre-attack','phase_name':'initial-access'}]},
        {'id':'tech-2','type':'attack-pattern','name':'Revoked technique','revoked':True,'external_references':[ref('T1059')]},
        {'id':'software-1','type':'malware','name':'Example malware','external_references':[ref('S0001')]},
        {'id':'relation-1','type':'relationship','source_ref':'group-1','target_ref':'tech-1','relationship_type':'uses','description':'APT28 exploited CVE-2024-12345 on an application.','external_references':[{'source_name':'Research report','url':'https://research.test/report'},{'url':'javascript:alert(1)'}]},
        {'id':'relation-2','type':'relationship','source_ref':'group-1','target_ref':'software-1','relationship_type':'uses'},
        {'id':'relation-3','type':'relationship','source_ref':'group-1','target_ref':'tech-2','relationship_type':'uses'},
        {'id':'old-relation','type':'relationship','modified':'2025-01-01T00:00:00Z','source_ref':'group-2','target_ref':'tech-1','relationship_type':'uses'},
        {'id':'old-relation','type':'relationship','modified':'2026-01-01T00:00:00Z','revoked':True,'source_ref':'group-2','target_ref':'tech-1','relationship_type':'uses'},
        {'id':'collection','type':'x-mitre-collection','x_mitre_version':'20.1'},
    ]}

def rss(title='APT28 targets Linux systems in Europe',body='Fancy Bear uses phishing. CVE-2024-12345 and T1190 are mentioned.',url='https://news.test/story',date=None):
    date=date or format_datetime(NOW-timedelta(hours=1))
    return f'<rss><channel><item><title>{title}</title><link>{url}</link><pubDate>{date}</pubDate><description><![CDATA[{body}]]></description></item></channel></rss>'.encode()


class ThreatIntelligenceTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name);self.owner=IntelStatus(self.root);self.threat=self.owner.threat
        self.registry=normalize_attack(bundle())
        self.owner.records[ACTOR_KEY]={'data':self.registry,'fetchedAt':NOW.isoformat()}

    def test_stix_uses_relationships_and_latest_revocations_define_historical_ttps(self):
        actor=self.registry['actors']['G0007']
        self.assertEqual(len(self.registry['actors']),2)
        self.assertEqual([row['id'] for row in actor['techniques']],['T1190'])
        self.assertEqual(actor['techniques'][0]['tactics'],['initial-access'])
        self.assertEqual(actor['platforms'],['Linux','Windows'])
        self.assertEqual(actor['cves'],['CVE-2024-12345'])
        self.assertEqual(actor['software'][0]['id'],'S0001')
        self.assertEqual(actor['techniques'][0]['references'],[{'title':'Research report','url':'https://research.test/report'}])
        self.assertEqual(self.registry['actors']['G0099']['techniques'],[])
        self.assertEqual(self.registry['version'],'20.1')
        with self.assertRaises(ValueError):normalize_attack({'objects':[]})

    def test_feed_mentions_are_separate_from_historical_group_ttps(self):
        rows=normalize_feed(rss(), 'cisa',self.registry['actors'],NOW)
        self.assertEqual(len(rows),1);row=rows[0]
        self.assertEqual(row['actorIds'],['G0007'])
        self.assertEqual(row['products'],['Linux'])
        self.assertEqual(row['regions'],['Europe'])
        self.assertEqual(row['cves'],['CVE-2024-12345'])
        self.assertEqual(row['techniques'],['T1190'])
        self.assertIn('Phishing / social engineering',row['behaviors'])
        self.assertNotIn('procedure',row);self.assertNotIn('description',row)
        self.assertFalse(row['exploitationLanguage'])
        self.assertEqual(self.registry['actors']['G0007']['techniques'][0]['id'],'T1190')

    def test_alias_boundaries_and_common_words_do_not_create_group_matches(self):
        rows=normalize_feed(rss('APT280 attacks cloud services','Hacker malware targets cloud.'),'google',self.registry['actors'],NOW)
        self.assertEqual(rows[0]['actorIds'],[])
        rows=normalize_feed(rss('Fancy Bear campaign','Phishing activity.'),'google',self.registry['actors'],NOW)
        self.assertEqual(rows[0]['actorIds'],['G0007'])

    def test_dates_links_and_xml_declarations_are_validated_without_fetching_articles(self):
        for value in ['javascript:alert(1)','file:///etc/passwd','https://user:password@news.test/','https://@news.test/','https://news.test/\n']:
            self.assertFalse(safe_url(value))
        self.assertEqual(normalize_feed(rss(date=format_datetime(NOW+timedelta(days=1))),'cisa',{},NOW),[])
        self.assertEqual(normalize_feed(rss(date='not a date'),'cisa',{},NOW),[])
        self.assertEqual(normalize_feed(rss(date=format_datetime(NOW-timedelta(days=366))),'cisa',{},NOW),[])
        with self.assertRaises(ValueError):normalize_feed(b'<!DOCTYPE rss><rss/>','cisa',{},NOW)
        with self.assertRaises(ValueError):normalize_feed(b'<html/>','cisa',{},NOW)
        self.assertEqual(normalize_feed(b'<rss><channel/></rss>','cisa',{},NOW),[])
        rows=normalize_feed(rss(url='https://news.test/story?utm_source=feed&amp;page=2#fragment'),'cisa',{},NOW)
        self.assertEqual(rows[0]['url'],'https://news.test/story?page=2')

    def test_atom_and_explicit_technique_ids_do_not_infer_techniques_from_keywords(self):
        xml=f'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>APT28 phishing</title><link rel="self" href="https://news.test/feed"/><link rel="alternate" href="https://news.test/article"/><published>{NOW.isoformat()}</published><summary>Cloud and credential theft. No technique identifiers.</summary></entry></feed>'.encode()
        row=normalize_feed(xml,'google',self.registry['actors'],NOW)[0]
        self.assertEqual(row['url'],'https://news.test/article');self.assertEqual(row['techniques'],[])
        self.assertIn('Credential theft / account abuse',row['behaviors'])

    def test_active_exploitation_language_is_conservative_and_not_attribution(self):
        row=normalize_feed(rss(body='Actively exploited CVE-2024-12345. Microsoft Windows was mentioned.'),'unit42',self.registry['actors'],NOW)[0]
        self.assertTrue(row['exploitationLanguage'])
        row=normalize_feed(rss(body='No observed exploitation. CVE-2024-12345 is not actively exploited.'),'unit42',self.registry['actors'],NOW)[0]
        self.assertFalse(row['exploitationLanguage'])
        self.assertNotIn('exploitedBy',row)

    def test_cve_spacing_and_exchange_context_keep_identifiers_and_product_mentions_precise(self):
        row=normalize_feed(rss(body='APT28 targeted IIS and ASP.NET using CVE 2024-12345. Cryptocurrency exchange accounts were discussed.'),'cisa',self.registry['actors'],NOW)[0]
        self.assertEqual(row['cves'],['CVE-2024-12345'])
        self.assertIn('Microsoft IIS / ASP.NET / .NET',row['products'])
        self.assertNotIn('Microsoft Exchange',row['products'])
        row=normalize_feed(rss(body='Microsoft Exchange Server was mentioned.'),'cisa',self.registry['actors'],NOW)[0]
        self.assertIn('Microsoft Exchange',row['products'])
        old_profile=self.registry['actors']['G0007']
        old_profile['techniques'][0]['procedure']='APT28 referenced CVE 2020-0688.'
        old_profile['cves']=[]
        with patch.object(self.threat,'tick',return_value=(self.owner.cached(ACTOR_KEY),{})):
            self.assertEqual(self.threat.snapshot('G0007')['actor']['cves'],['CVE-2020-0688'])

    def test_partial_feed_failure_preserves_saved_reports_and_labels_failed_source(self):
        old=normalize_feed(rss(url='https://old.test/report'),'cisa',self.registry['actors'],NOW)[0]
        self.owner.records[NEWS_KEY]={'data':{'stories':[old],'feeds':{'cisa':{'fetchedAt':NOW.isoformat()}}},'fetchedAt':NOW.isoformat()}
        def fetch(url,**kwargs):
            if url==FEEDS['cisa'][2]:raise OSError('offline')
            return rss(url='https://current.test/report')
        with patch('threat_intel.fetch_public',side_effect=fetch):data,_,warnings=self.threat.load_news()
        self.assertEqual({row['url'] for row in data['stories']},{'https://old.test/report','https://current.test/report'})
        self.assertIn('error',data['feeds']['cisa']);self.assertTrue(warnings)
        self.assertEqual(data['actorVersion'],NOW.isoformat())
        self.assertNotIn('description',data['stories'][0])

    def test_cache_survives_failure_and_reload_and_invalid_actor_never_schedules(self):
        with patch.object(self.threat,'load_actors',return_value=(self.registry,'MITRE',[])):
            self.owner.refresh(ACTOR_KEY,self.threat.load_actors)
        self.assertIn('G0007',IntelStatus(self.root).cached(ACTOR_KEY)['data']['actors'])
        with patch('threat_intel.fetch_public',side_effect=OSError):self.owner.refresh(ACTOR_KEY,self.threat.load_actors)
        self.assertIn('G0007',self.owner.cached(ACTOR_KEY)['data']['actors']);self.assertIn('error',self.owner.cached(ACTOR_KEY))
        with patch.object(self.threat,'tick') as tick,self.assertRaises(ValueError):self.threat.snapshot('../../etc/passwd')
        tick.assert_not_called()

    def test_actor_snapshot_keeps_kev_overlap_distinct_and_cannot_turn_mention_into_exploitation(self):
        row=normalize_feed(rss(),'cisa',self.registry['actors'],NOW)[0]
        self.owner.records[NEWS_KEY]={'data':{'stories':[row],'feeds':{'cisa':{'fetchedAt':NOW.isoformat()}},'actorVersion':NOW.isoformat()},'fetchedAt':NOW.isoformat()}
        self.owner.records['kev']={'data':{'entries':[{'cveID':'CVE-2024-12345','product':'Example','vendorProject':'Vendor','dateAdded':'2026-01-01'}]},'fetchedAt':NOW.isoformat()}
        with patch.object(self.threat,'tick',return_value=(self.owner.cached(ACTOR_KEY),self.owner.cached(NEWS_KEY))):
            profile=self.threat.snapshot('G0007');overview=self.threat.snapshot()
            with self.assertRaises(ValueError):self.threat.snapshot('G9999')
        self.assertEqual(profile['actor']['id'],'G0007');self.assertEqual(len(profile['stories']),1)
        self.assertIn('CVE-2024-12345',profile['kevEntries']);self.assertNotIn('exploitedBy',profile['stories'][0])
        self.assertIn('T1190',overview['techniqueIndex']);self.assertNotIn('techniques',overview['actors'][0])

    def test_http_contract_and_cross_site_or_bad_actor_rejection(self):
        class QuietHandler(PortableSecOpsHandler):
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),partial(QuietHandler,directory=str(self.root)))
        server.intelligence=self.owner
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3);self.addCleanup(connection.close)
        sign_in_client(self, server, connection)
        with patch.object(self.threat,'tick',return_value=(self.owner.cached(ACTOR_KEY),{})):
            for path,headers,status in [('/api/threat-intelligence',{},200),('/api/threat-intelligence?actor=G0007',{},200),('/api/threat-intelligence?actor=not-a-group',{},400),('/api/threat-intelligence',{'Sec-Fetch-Site':'cross-site'},403)]:
                connection.request('GET',path,headers=headers);response=connection.getresponse()
                self.assertEqual(response.status,status)
                if status==200:self.assertEqual(response.getheader('Cache-Control'),'no-store')
                response.read()

if __name__=='__main__':unittest.main()
