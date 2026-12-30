"""Curated Markdown is catalogue evidence, not claims, credentials or live activity."""
import json
import tempfile
import unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
from unittest.mock import Mock,patch
from deepdark_cti import REPOSITORY,SOURCE_FILE,parse_ransomware_table
from intel_status import IntelStatus
from ransomware_intel import RANSOM_KEY,SOURCES,group_id

NOW=datetime.now(timezone.utc)
MARKDOWN=b'''| Name | Status | User:Password | Tox ID | RSS |
| --- | --- | --- | --- | --- |
| [RANSOMWARE GROUPS MONITORING TOOL](https://tracker.test/) | ONLINE | utility-secret | | |
| [Qilin (Dark)](http://hidden.onion/) | ONLINE | user:secret | tox-private-id | |
| [Qilin (Deep)](https://hidden.test/) | OFFLINE | do-not-retain | | |
| [Example (aka Variant)](http://other.onion/) | ONLINE | secret | | |
| 8BASE | OFFLINE | | | |
'''

class DeepDarkParserTests(unittest.TestCase):
 def test_explicit_site_variants_merge_but_actor_alias_qualifiers_are_preserved(self):
  rows,count=parse_ransomware_table(MARKDOWN)
  self.assertEqual(count,4);self.assertEqual(len(rows),3)
  qilin=next(row for row in rows if row['name']=='Qilin')
  self.assertEqual(qilin['rows'],2);self.assertEqual(qilin['statuses'],['OFFLINE','ONLINE'])
  self.assertEqual(qilin['labels'],['Qilin (Dark)','Qilin (Deep)'])
  self.assertIn('Example (aka Variant)',[row['name'] for row in rows])
  self.assertTrue(all(row['reference']==SOURCE_FILE for row in rows))
 def test_credentials_contacts_and_listed_site_urls_are_not_retained(self):
  rows,_=parse_ransomware_table(MARKDOWN);payload=json.dumps(rows)
  for value in ['hidden.onion','hidden.test','user:secret','tox-private-id','utility-secret','do-not-retain']:
   self.assertNotIn(value,payload)
  self.assertFalse(any('RANSOMWARE GROUPS MONITORING' in row['name'] for row in rows))
 def test_malformed_or_empty_source_is_a_failure_not_a_measured_zero(self):
  for value in [b'<html>Error</html>',b'|Name|Status|\n|---|---|',b'|Link|State|\n|---|---|\n|Name|ONLINE|',b'\xff']:
   with self.subTest(value=value),self.assertRaises((ValueError,UnicodeDecodeError)):parse_ransomware_table(value)
 def test_html_is_plain_text_and_escaped_pipes_cannot_shift_the_status_column(self):
  rows,_=parse_ransomware_table(b'|Name|Status|Private|\n|---|---|---|\n|<b>Example\\|Name</b>|ONLINE|credential|\n')
  self.assertEqual(rows[0]['name'],'Example|Name');self.assertEqual(rows[0]['statuses'],['ONLINE'])
  self.assertNotIn('credential',json.dumps(rows));self.assertNotIn('<b>',json.dumps(rows))

class DeepDarkIntegrationTests(unittest.TestCase):
 def setUp(self):
  temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup);self.root=Path(temporary.name);self.owner=IntelStatus(self.root);self.ransom=self.owner.threat.ransomware
 def fetch(self,url):
  key=next(key for key,value in SOURCES.items() if value['url']==url)
  if key=='deepdark-gangs':return MARKDOWN
  if key=='look-groups':data=['Qilin']
  elif key=='watch-groups':data=[{'name':'Legacy'}]
  elif key=='misp':data={'values':[{'value':'Example family','meta':{}}]}
  else:data=[]
  return json.dumps(data).encode()
 def seed(self):
  self.ransom.fetcher=self.fetch;data,source,warnings=self.ransom.load()
  self.owner.records[RANSOM_KEY]={'data':data,'fetchedAt':NOW.isoformat()};return data
 def snapshot(self):
  with patch.object(self.ransom,'tick',return_value=self.owner.cached(RANSOM_KEY)):return self.ransom.snapshot()
 def test_source_is_attributed_and_does_not_create_claims_or_incident_timestamps(self):
  data=self.seed();snapshot=self.snapshot()
  self.assertEqual(len(snapshot['groups']),4);self.assertEqual(snapshot['claims'],[])
  row=next(row for row in snapshot['groups'] if row['name']=='Example (aka Variant)')
  self.assertTrue(row['deepdarkListed']);self.assertFalse(row['currentCatalogue']);self.assertIsNone(row['lastObserved'])
  self.assertEqual(row['claims30'],0);self.assertNotIn('active',row);self.assertEqual(row['url'],SOURCE_FILE)
  source=next(source for source in snapshot['sources'] if source['key']=='deepdark-gangs')
  self.assertEqual(source['count'],3);self.assertEqual(source['listedRows'],4);self.assertEqual(source['url'],REPOSITORY)
  self.owner.threat.daily.update({}, {},self.owner.cached(RANSOM_KEY),{},now=NOW)
  brief=self.owner.threat.daily.snapshot();metrics=brief['briefings'][brief['days'][0]]['metrics']
  self.assertEqual(metrics['claimPosts24h'],0);self.assertEqual(metrics['catalogueNames'],4)
 def test_failed_refresh_retains_source_labels_and_marks_cache(self):
  self.seed();self.owner.records[RANSOM_KEY]['data']['sources']['deepdark-gangs']['fetchedAt']=(NOW-timedelta(days=2)).isoformat()
  def fetch(url):
   if url==SOURCES['deepdark-gangs']['url']:raise OSError('offline')
   return self.fetch(url)
  self.ransom.fetcher=fetch;data,_,warnings=self.ransom.load()
  self.assertTrue(warnings);self.owner.records[RANSOM_KEY]={'data':data,'fetchedAt':NOW.isoformat()}
  snapshot=self.snapshot();self.assertEqual(next(source for source in snapshot['sources'] if source['key']=='deepdark-gangs')['state'],'cached')
  self.assertEqual(next(row for row in snapshot['groups'] if row['id']==group_id('Qilin'))['deepdarkReference']['statuses'],['OFFLINE','ONLINE'])
 def test_new_source_and_expired_claim_feed_are_scheduled_even_if_aggregate_cache_is_fresh(self):
  self.seed();self.owner.schedule=Mock(return_value={})
  del self.owner.records[RANSOM_KEY]['data']['sources']['deepdark-gangs']
  self.ransom.tick();self.assertTrue(self.owner.schedule.call_args.args[3])
  self.owner.records[RANSOM_KEY]['data']['sources']['deepdark-gangs']={'fetchedAt':NOW.isoformat()}
  self.owner.records[RANSOM_KEY]['data']['sources']['look-posts']['fetchedAt']=(NOW-timedelta(hours=1)).isoformat()
  self.ransom.tick();self.assertTrue(self.owner.schedule.call_args.args[3])

if __name__=='__main__':unittest.main()
