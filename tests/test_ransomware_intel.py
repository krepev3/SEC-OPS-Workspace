from portal_test_support import sign_in_client
"""Ransomware catalogue/claim boundaries, daily history and the read-only API."""
import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime,timedelta,timezone
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from intel_status import IntelStatus
from portable_secops import PortableSecOpsHandler
from ransomware_intel import RANSOM_KEY,SOURCES,canonical_name,group_id,normalize_names,normalize_families,normalize_claims
from threat_daily import DailyBriefings
from threat_intel import normalize_feed

NOW=datetime.now(timezone.utc)

def post(name='Qilin',title='Example organisation',stamp=None,**extra):
 return {'group_name':name,'post_title':title,'discovered':stamp or (NOW-timedelta(hours=1)).isoformat(),**extra}

def families():
 return {'version':3,'values':[{'uuid':'family-one','value':'Example ransomware','description':'Published family reference','meta':{'synonyms':['Variant A'],'refs':['https://research.test/advisory','http://bad.onion/file','magnet:secret'],'payment-method':'Do not retain'}}]}

class RansomwareTests(unittest.TestCase):
 def setUp(self):
  temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup);self.root=Path(temp.name);self.owner=IntelStatus(self.root);self.ransom=self.owner.threat.ransomware
 def fetch(self,url):
  key=next(key for key,definition in SOURCES.items() if definition['url']==url)
  if key=='look-groups':value=['Qilin','ALPHA']
  elif key=='deepdark-gangs':return b'| Name | Status | User:Password |\n| --- | --- | --- |\n| [Qilin (Dark)](http://bad.onion/) | ONLINE | do-not-retain |\n'
  elif key=='watch-groups':value=[{'name':'qilin','locations':[{'slug':'http://bad.onion','updated':'2025-06-17 00:00:00'}]},{'name':'Legacy'}]
  elif key=='misp':value=families()
  else:value=[post(description='stolen data must not be retained',link='http://bad.onion/file',magnet='magnet:secret',screen='secret'),post(title='Private title',private=True)]
  return json.dumps(value).encode()
 def load(self):
  self.ransom.fetcher=self.fetch;data,source,warnings=self.ransom.load();self.owner.records[RANSOM_KEY]={'data':data,'fetchedAt':NOW.isoformat()};return data
 def test_names_merge_only_exact_canonical_names_and_families_remain_distinct(self):
  self.assertEqual(group_id(' Qilin '),group_id('qilin'));self.assertNotEqual(group_id('Lockbit'),group_id('Lockbit3'))
  self.assertEqual(normalize_names([' Qilin ','qilin','Lockbit3']),['Lockbit3','Qilin'])
  rows=normalize_families(families());self.assertEqual(rows[0]['aliases'],['Variant A']);self.assertEqual(rows[0]['references'],['https://research.test/advisory'])
  self.assertNotIn('payment-method',json.dumps(rows))
  with self.assertRaises(ValueError):normalize_names([])
  with self.assertRaises(ValueError):normalize_families({'values':[]})
 def test_claim_metadata_excludes_private_posts_leak_content_and_future_or_old_dates(self):
  raw=post(description='stolen data',link='http://bad.onion',magnet='magnet:secret',screen='secret')
  rows=normalize_claims([raw,post(title='Private',private=True),post(title='Future',stamp=(NOW+timedelta(days=1)).isoformat()),post(title='Old',stamp=(NOW-timedelta(days=366)).isoformat())],'look-recent',NOW)
  self.assertEqual(len(rows),1);encoded=json.dumps(rows)
  for value in ['stolen data','.onion','magnet','screen','Private']:self.assertNotIn(value,encoded)
  self.assertEqual(rows[0]['country'],None);self.assertEqual(rows[0]['sector'],None)
  self.assertEqual(rows[0]['url'],'https://www.ransomlook.io/group/Qilin')
  self.assertEqual(normalize_claims({'posts':[]},'look-posts',NOW),[])
  with self.assertRaises(ValueError):normalize_claims({'invalid':[]},'look-posts',NOW)
 def test_recent_and_history_posts_deduplicate_without_calling_a_claim_an_incident(self):
  data=self.load();self.assertEqual(len(data['claims']),1);self.assertEqual(data['claims'][0]['sourceKeys'],['look-posts','look-recent'])
  with patch.object(self.ransom,'tick',return_value=self.owner.cached(RANSOM_KEY)):result=self.ransom.snapshot()
  self.assertEqual(len(result['groups']),3);self.assertEqual(len(result['families']),1)
  qilin=next(row for row in result['groups'] if canonical_name(row['name'])=='qilin')
  legacy=next(row for row in result['groups'] if row['name']=='Legacy')
  self.assertTrue(qilin['currentCatalogue']);self.assertEqual(qilin['claims30'],1)
  self.assertTrue(legacy['archiveOnly']);self.assertEqual(legacy['claims30'],0)
  self.assertNotIn('active',qilin);self.assertNotIn('confirmedBreach',result['claims'][0])
 def test_partial_failure_preserves_claims_and_archive_role_is_never_live_activity(self):
  self.load()
  def fail(url):
   if 'ransomlook.io/api/' in url:raise OSError('offline')
   return self.fetch(url)
  # Expire providers so failed sources are checked, instead of treating cached catalogues as a new collection.
  for meta in self.owner.records[RANSOM_KEY]['data']['sources'].values():meta['fetchedAt']=(NOW-timedelta(days=8)).isoformat()
  self.ransom.fetcher=fail;data,_,warnings=self.ransom.load()
  self.assertEqual(len(data['claims']),1);self.assertTrue(warnings);self.assertIn('error',data['sources']['look-posts'])
  self.owner.records[RANSOM_KEY]={'data':data,'fetchedAt':NOW.isoformat()}
  with patch.object(self.ransom,'tick',return_value=self.owner.cached(RANSOM_KEY)):snapshot=self.ransom.snapshot()
  self.assertEqual(next(s for s in snapshot['sources'] if s['key']=='look-posts')['state'],'cached')
  self.assertIn('Historical',next(s for s in snapshot['sources'] if s['key']=='watch-groups')['role'])
 def test_stable_catalogues_use_daily_ttls_while_manual_refresh_checks_claims(self):
  self.load();calls=[]
  def fetch(url):calls.append(url);return self.fetch(url)
  self.ransom.fetcher=fetch;self.ransom.load();self.assertEqual(calls,[])
  self.ransom.load(force_claims=True);self.assertEqual(set(calls),{SOURCES['look-posts']['url'],SOURCES['look-recent']['url']})
 def test_ransomware_name_matching_is_a_news_lead_and_generic_words_require_context(self):
  xml=f'<rss><channel><item><title>Qilin ransomware targets systems</title><link>https://news.test/story</link><pubDate>{NOW.isoformat()}</pubDate><description>Other groups play games.</description></item></channel></rss>'.encode()
  # Atom/ISO timestamps in RSS are also valid date inputs.
  row=normalize_feed(xml,'cisa',{},NOW,['Qilin','play'])[0]
  self.assertEqual(row['ransomwareNames'],['Qilin'])
  self.assertEqual(row['ransomwareIds'],[group_id('Qilin')]);self.assertNotIn('exploitedBy',row)
 def test_tracker_api_is_read_only_and_rejects_cross_site_browser_requests(self):
  self.load()
  class Quiet(PortableSecOpsHandler):
   def log_message(self,*args):pass
  server=ThreadingHTTPServer(('127.0.0.1',0),partial(Quiet,directory=str(self.root)));server.intelligence=self.owner
  threading.Thread(target=server.serve_forever,daemon=True).start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
  connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3);self.addCleanup(connection.close)
  sign_in_client(self, server, connection)
  with patch.object(self.owner.threat,'tick',return_value=({},self.owner.cached('threat-news-v1'))),patch.object(self.ransom,'tick',return_value=self.owner.cached(RANSOM_KEY)):
   for headers,expected in [({},200),({'Sec-Fetch-Site':'cross-site'},403)]:
    connection.request('GET','/api/ransomware-intelligence',headers=headers);response=connection.getresponse();self.assertEqual(response.status,expected)
    payload=json.loads(response.read())
    if expected==200:self.assertEqual(len(payload['groups']),3);self.assertIn('daily',payload);self.assertIn('newsReports',payload)
  connection.request('GET','/.intel-cache/threat-daily-v1.json');response=connection.getresponse();self.assertEqual(response.status,404);response.read()
 def test_older_unverified_news_name_matches_are_cleared_when_matcher_changes(self):
  from threat_intel import NEWS_KEY
  legacy={'url':'https://old.test/story','id':'old','title':'Unverified old name match','published':NOW.isoformat(),'ransomwareNames':['play'],'ransomwareIds':[group_id('play')]}
  self.owner.records[NEWS_KEY]={'fetchedAt':NOW.isoformat(),'data':{'stories':[legacy],'feeds':{}}}
  xml=f'<rss><channel><item><title>Public ransomware report</title><link>https://news.test/story</link><pubDate>{NOW.isoformat()}</pubDate></item></channel></rss>'.encode()
  with patch('threat_intel.fetch_public',return_value=xml):data,_,_=self.owner.threat.load_news()
  old=next(row for row in data['stories'] if row['id']=='old')
  self.assertEqual(old['ransomwareNames'],[]);self.assertEqual(data['ransomwareMatcherVersion'],3)

class DailyBriefingTests(unittest.TestCase):
 def setUp(self):
  temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name);self.daily=DailyBriefings(self.root)
 def test_unknown_and_observed_zero_are_distinct_and_history_survives_reload(self):
  self.daily.update({}, {}, {}, {},now=NOW)
  day=NOW.astimezone(__import__('zoneinfo').ZoneInfo('Asia/Kuala_Lumpur')).date().isoformat()
  self.assertIsNone(self.daily.snapshot()['briefings'][day]['metrics']['reports24h'])
  news={'fetchedAt':NOW.isoformat(),'data':{'stories':[]}}
  ransom={'fetchedAt':NOW.isoformat(),'data':{'claims':[],'sources':{'look-posts':{'fetchedAt':NOW.isoformat()}}}}
  self.daily.update({},news,ransom,{},now=NOW+timedelta(minutes=1))
  self.assertEqual(self.daily.snapshot()['briefings'][day]['metrics']['reports24h'],0)
  self.assertEqual(self.daily.snapshot()['briefings'][day]['metrics']['claimPosts24h'],0)
  self.assertEqual(DailyBriefings(self.root).snapshot()['days'],[day])
  self.assertEqual(list(self.root.glob('.threat-daily-*')),[])
 def test_malaysia_day_rollover_creates_a_new_daily_window_and_retains_previous_as_of(self):
  before=datetime(2026,12,13,15,59,tzinfo=timezone.utc);after=before+timedelta(minutes=2)
  report={'title':'Public report','url':'https://news.test/report','source':'Source','published':(before-timedelta(hours=1)).isoformat(),'cves':['CVE-2024-12345']}
  news={'fetchedAt':before.isoformat(),'data':{'stories':[report]}}
  claims={'fetchedAt':before.isoformat(),'data':{'claims':[{'groupId':group_id('Qilin'),'group':'Qilin','discovered':before.isoformat()}],'sources':{'look-posts':{'fetchedAt':before.isoformat()}},'providers':{'look-groups':['Qilin']}}}
  self.daily.update({},news,claims,{},now=before);self.daily.update({},news,claims,{},now=after)
  history=self.daily.snapshot();self.assertEqual(history['days'],['2026-12-14','2026-12-13'])
  self.assertEqual(history['briefings']['2026-12-13']['updatedAt'],before.isoformat())
  self.assertEqual(history['briefings']['2026-12-14']['metrics']['claimPosts24h'],1)
  self.assertEqual(history['briefings']['2026-12-14']['metrics']['mentionedCves24h'],1)
  self.daily.update({},news,claims,{},now=after+timedelta(days=91));self.assertEqual(len(self.daily.snapshot()['days']),1)
 def test_failed_disk_write_is_visible_and_a_corrupt_cache_cannot_crash_briefings(self):
  self.daily.path.write_text('[]');self.daily.load();self.assertEqual(self.daily.snapshot()['days'],[])
  with patch('threat_daily.os.replace',side_effect=PermissionError):self.daily.update({}, {}, {}, {},now=NOW)
  self.assertTrue(self.daily.snapshot()['error']);self.assertEqual(list(self.root.glob('.threat-daily-*')),[])

if __name__=='__main__':unittest.main()
