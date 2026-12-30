"""Persistent daily CTI briefings with explicit rolling windows and source coverage."""
from __future__ import annotations
import json
import os
import tempfile
import threading
from collections import Counter
from datetime import datetime,timedelta,timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from intel_status import parse_time
from ransomware_intel import GROUP_CATALOGUES

MYT=ZoneInfo('Asia/Kuala_Lumpur')

class DailyBriefings:
 def __init__(self,root:Path):
  self.path=root/'threat-daily-v1.json';self.lock=threading.RLock();self.history={};self.loaded=False;self.fingerprint=None;self.error=None
 def load(self):
  if self.loaded:return
  try:
   if not self.path.is_symlink() and self.path.stat().st_size<=4*1024*1024:
    data=json.loads(self.path.read_text())
    if isinstance(data,dict) and data.get('schema')==1 and isinstance(data.get('history'),dict):
     for day,value in data['history'].items():
      try:valid=datetime.strptime(day,'%Y-%m-%d').date().isoformat()==day
      except (ValueError,TypeError):valid=False
      if valid and isinstance(value,dict) and value.get('day')==day and isinstance(value.get('metrics'),dict):self.history[day]=value
  except (OSError,ValueError,TypeError):pass
  self.loaded=True
 def update(self,actors,news,ransomware,kev,*,now=None):
  now=now or datetime.now(timezone.utc);day=now.astimezone(MYT).date().isoformat()
  fingerprint=(day,int(now.timestamp())//900,actors.get('fetchedAt'),news.get('fetchedAt'),ransomware.get('fetchedAt'),kev.get('fetchedAt'),bool(news.get('error')),bool(ransomware.get('error')))
  with self.lock:
   self.load()
   if fingerprint==self.fingerprint:return
   cutoff=now-timedelta(hours=24)
   reports=[row for row in news.get('data',{}).get('stories',[]) if cutoff<=parse_time(row['published'])<=now]
   claims=[row for row in ransomware.get('data',{}).get('claims',[]) if cutoff<=parse_time(row['discovered'])<=now]
   ransom_data=ransomware.get('data',{});sources=ransom_data.get('sources',{})
   news_known=bool(news.get('fetchedAt'));claims_known=any(sources.get(key,{}).get('fetchedAt') for key in ['look-posts','look-recent'])
   catalogue_known=any(ransom_data.get('providers',{}).get(key) for key in GROUP_CATALOGUES)
   known_groups={name.casefold() for key in GROUP_CATALOGUES for name in ransom_data.get('providers',{}).get(key,[])}
   known_groups.update(row['group'].casefold() for row in ransom_data.get('claims',[]))
   cves=sorted({value for row in reports for value in row.get('cves',[])})
   kev_ids={row['cveID'] for row in kev.get('data',{}).get('entries',[])}
   coverage=[{'name':'MITRE ATT&CK profiles','fetchedAt':actors.get('fetchedAt'),'error':bool(actors.get('error'))},
    {'name':'Public threat reporting','fetchedAt':news.get('fetchedAt'),'error':bool(news.get('error') or news.get('warnings'))}]
   for key,meta in sources.items():coverage.append({'name':key,'fetchedAt':meta.get('fetchedAt'),'error':bool(meta.get('error') or ransomware.get('error'))})
   source_ttls={'MITRE ATT&CK profiles':86400,'Public threat reporting':900,'look-groups':86400,'deepdark-gangs':86400,'misp':86400,'watch-groups':604800}
   for source in coverage:
    try:source['stale']=not source['fetchedAt'] or (now-parse_time(source['fetchedAt'])).total_seconds()>=source_ttls.get(source['name'],900)
    except (ValueError,TypeError):source['stale']=True
   # These are collection metrics, never victim-confirmed incident or global gang counts.
   brief={'day':day,'updatedAt':now.isoformat(),'windowStart':cutoff.isoformat(),'windowEnd':now.isoformat(),
    'metrics':{'reports24h':len(reports) if news_known else None,'claimPosts24h':len(claims) if claims_known else None,
     'claimingGroups24h':len({row['groupId'] for row in claims}) if claims_known else None,
     'mentionedCves24h':len(cves) if news_known else None,'kevCves24h':len(set(cves)&kev_ids) if news_known and kev.get('fetchedAt') else None,
     'catalogueNames':len(known_groups) if catalogue_known else None},
    'headlines':[{'title':row['title'],'url':row['url'],'source':row['source'],'published':row['published']} for row in sorted(reports,key=lambda row:row['published'],reverse=True)[:5]],
    'topClaimingGroups':[{'name':next(row['group'] for row in claims if row['groupId']==identifier),'count':count} for identifier,count in Counter(row['groupId'] for row in claims).most_common(5)],
    'mentionedCves':cves,'coverage':coverage}
   self.history[day]=brief
   earliest=(now.astimezone(MYT).date()-timedelta(days=89)).isoformat()
   self.history={key:value for key,value in self.history.items() if earliest<=key<=day}
   self.error=None
   try:
    self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    descriptor,name=tempfile.mkstemp(prefix='.threat-daily-',suffix='.tmp',dir=self.path.parent)
    temporary=Path(name)
    try:
     with os.fdopen(descriptor,'w',encoding='utf-8') as stream:
      json.dump({'schema':1,'history':self.history},stream,separators=(',',':'));stream.flush();os.fsync(stream.fileno())
     os.replace(temporary,self.path)
    finally:temporary.unlink(missing_ok=True)
   except OSError:self.error='Daily history is currently held in memory; disk persistence is unavailable.'
   self.fingerprint=fingerprint
 def snapshot(self):
  with self.lock:
   self.load();return {'days':sorted(self.history,reverse=True),'briefings':dict(self.history),'error':self.error,'retentionDays':90}
