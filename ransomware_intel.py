"""Bounded public ransomware catalogues and claim metadata, without leak content."""
from __future__ import annotations
import hashlib
import json
import re
import threading
from collections import Counter
from datetime import datetime,timedelta,timezone
from urllib.parse import quote,urlsplit

from intel_status import parse_time,plain_text
from deepdark_cti import REPOSITORY as DEEPDARK_REPOSITORY, SOURCE_RAW as DEEPDARK_RAW, parse_ransomware_table

RANSOM_KEY='threat-ransomware-v1'
GROUP_CATALOGUES=('look-groups','deepdark-gangs','watch-groups')
SOURCES={
 'look-groups':{'name':'RansomLook group catalogue','url':'https://www.ransomlook.io/api/groups','home':'https://www.ransomlook.io/browse','role':'Current catalogue','ttl':86400},
 'deepdark-gangs':{'name':'deepdarkCTI ransomware catalogue','url':DEEPDARK_RAW,'home':DEEPDARK_REPOSITORY,'role':'Curated reference · publisher site-status labels','ttl':86400},
 'look-posts':{'name':'RansomLook claim history','url':'https://www.ransomlook.io/api/posts?days=90','home':'https://www.ransomlook.io/recent','role':'Public claim posts · requested 90 days','ttl':900},
 'look-recent':{'name':'RansomLook latest claims','url':'https://www.ransomlook.io/api/recent','home':'https://www.ransomlook.io/recent','role':'Latest 100 public posts','ttl':900},
 'misp':{'name':'MISP ransomware galaxy','url':'https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json','home':'https://github.com/MISP/misp-galaxy/blob/main/clusters/ransomware.json','role':'Ransomware family reference','ttl':86400},
 'watch-groups':{'name':'Ransomwatch archive','url':'https://raw.githubusercontent.com/joshhighet/ransomwatch/main/groups.json','home':'https://github.com/joshhighet/ransomwatch','role':'Historical catalogue · repository archived','ttl':604800},
}

def clean(value,limit=300):
 return plain_text(str(value or ''))[:limit]

def canonical_name(value):
 return ' '.join(clean(value,120).split()).casefold()

def group_id(value):
 return 'RG-'+hashlib.sha256(canonical_name(value).encode()).hexdigest()[:16]

def reference_url(value):
 try:
  parsed=urlsplit(value)
  return parsed.scheme in {'https','http'} and bool(parsed.hostname) and not parsed.hostname.endswith(('.onion','.i2p')) and parsed.username is None and parsed.password is None and not re.search(r'[\s\\\x00-\x1f\x7f]',value)
 except (TypeError,ValueError):return False

def normalize_names(data):
 if not isinstance(data,list) or not data:raise ValueError('Expected a non-empty group catalogue')
 names={}
 for item in data:
  value=item if isinstance(item,str) else item.get('name') if isinstance(item,dict) else None
  if isinstance(value,str) and canonical_name(value):names.setdefault(canonical_name(value),clean(value,120))
 if not names:raise ValueError('No group names supplied')
 return sorted(names.values(),key=str.casefold)

def normalize_families(data):
 if not isinstance(data,dict) or not isinstance(data.get('values'),list) or not data['values']:raise ValueError('Expected MISP ransomware family records')
 rows={}
 for item in data['values']:
  if not isinstance(item,dict) or not isinstance(item.get('value'),str):continue
  name=clean(item['value'],200)
  if not name:continue
  identifier='RF-'+hashlib.sha256(str(item.get('uuid') or name).encode()).hexdigest()[:16]
  meta=item.get('meta') if isinstance(item.get('meta'),dict) else {}
  refs=meta.get('refs',[]);refs=[refs] if isinstance(refs,str) else refs
  aliases=meta.get('synonyms',[]);aliases=[aliases] if isinstance(aliases,str) else aliases
  rows[identifier]={'id':identifier,'name':name,'description':clean(item.get('description'),1000),
   'aliases':[clean(alias,120) for alias in aliases if isinstance(alias,str)][:30],
   'references':[url for url in refs if isinstance(url,str) and reference_url(url)][:8]}
 if not rows:raise ValueError('No readable ransomware family records')
 return sorted(rows.values(),key=lambda row:row['name'].casefold())

def normalize_claims(data,key,now=None):
 now=now or datetime.now(timezone.utc)
 if isinstance(data,dict):data=data.get('posts')
 if not isinstance(data,list):raise ValueError('Expected public claim posts')
 if len(data)>20000:raise ValueError('Claim response exceeds record limit')
 rows={}
 for item in data:
  if not isinstance(item,dict) or item.get('private'):continue
  name=clean(item.get('group_name'),120);title=clean(item.get('post_title'),240)
  if not name or not title or not isinstance(item.get('discovered'),str):continue
  try:stamp=parse_time(item['discovered']).astimezone(timezone.utc)
  except (ValueError,TypeError):continue
  if not now-timedelta(days=365)<=stamp<=now+timedelta(minutes=5):continue
  identity='\0'.join([canonical_name(name),canonical_name(title),stamp.isoformat()])
  identifier='RC-'+hashlib.sha256(identity.encode()).hexdigest()[:20]
  country=clean(item.get('country'),2).upper() if re.fullmatch('[A-Za-z]{2}',str(item.get('country') or '')) else None
  rows[identifier]={'id':identifier,'groupId':group_id(name),'group':name,'title':title,'discovered':stamp.isoformat(),
   'country':country,'sector':clean(item.get('activity') or item.get('sector'),100) or None,'sourceKeys':[key],
   'url':'https://www.ransomlook.io/group/'+quote(name,safe='')}
 return list(rows.values())

class RansomwareIntel:
 def __init__(self,owner,fetcher):
  self.owner=owner;self.fetcher=fetcher
 def load(self,force_claims=False):
  previous=self.owner.cached(RANSOM_KEY).get('data',{});now=datetime.now(timezone.utc)
  providers=dict(previous.get('providers',{}));metadata=dict(previous.get('sources',{}))
  deepdark_listings=previous.get('deepdarkListings',[])
  claims={row['id']:dict(row) for row in previous.get('claims',[])}
  warnings=[];successes=0;results=[];lock=threading.Lock();slots=threading.Semaphore(3)
  def collect(key,definition):
   prior=metadata.get(key,{})
   try:fresh=prior.get('fetchedAt') and (now-parse_time(prior['fetchedAt'])).total_seconds()<definition['ttl'] and not prior.get('error')
   except (TypeError,ValueError):fresh=False
   if fresh and not (force_claims and key in {'look-posts','look-recent'}):return key,None,prior,False
   try:
    raw=self.fetcher(definition['url'])
    if key=='deepdark-gangs':
     rows,listed_rows=parse_ransomware_table(raw)
     meta={'fetchedAt':now.isoformat(),'count':len(rows),'listedRows':listed_rows}
     return key,rows,meta,True
    payload=json.loads(raw)
    if key in {'look-groups','watch-groups'}:
     rows=normalize_names(payload)
     stamps=[location.get('updated') for item in payload if isinstance(item,dict) for location in item.get('locations',[]) if isinstance(location,dict) and isinstance(location.get('updated'),str)] if key=='watch-groups' else []
     meta={'fetchedAt':now.isoformat(),'count':len(rows),'upstreamLatest':max(stamps) if stamps else None}
    elif key=='misp':
     rows=normalize_families(payload);meta={'fetchedAt':now.isoformat(),'count':len(rows),'version':payload.get('version')}
    else:
     rows=normalize_claims(payload,key,now);meta={'fetchedAt':now.isoformat(),'count':len(rows),'upstreamLatest':max((row['discovered'] for row in rows),default=None)}
    return key,rows,meta,True
   except Exception:return key,None,{**prior,'error':'Source unavailable; last successful data retained.'},False
  def worker(key,definition):
   with slots:result=collect(key,definition)
   with lock:results.append(result)
  threads=[]
  for key,definition in SOURCES.items():
   thread=threading.Thread(target=worker,args=(key,definition),daemon=True,name='ransom-'+key);thread.start();threads.append(thread)
  for thread in threads:thread.join()
  for key,rows,meta,success in results:
   metadata[key]=meta;successes+=int(success)
   if meta.get('error'):warnings.append(SOURCES[key]['name']+' is unavailable; saved data are retained.')
   if rows is None:continue
   if key=='deepdark-gangs':
    deepdark_listings=rows;providers[key]=[row['name'] for row in rows]
   elif key in {'look-posts','look-recent'}:
    for row in rows:
     before=claims.get(row['id'])
     if before:
      row['sourceKeys']=sorted(set(before.get('sourceKeys',[])+row['sourceKeys']))
      row['country']=row['country'] or before.get('country');row['sector']=row['sector'] or before.get('sector')
     claims[row['id']]=row
   else:providers[key]=rows
  if not successes and not any(value.get('fetchedAt') for value in metadata.values()):raise ValueError('Public ransomware sources unavailable')
  retained=[row for row in claims.values() if now-timedelta(days=365)<=parse_time(row['discovered'])<=now+timedelta(minutes=5)]
  retained.sort(key=lambda row:(row['discovered'],row['id']),reverse=True)
  if len(retained)>12000:warnings.append('Saved claim history is capped at 12,000 posts; counts cover retained data.')
  names=sorted({canonical_name(value) for key in GROUP_CATALOGUES for value in providers.get(key,[])})
  return {'schema':1,'providers':providers,'claims':retained[:12000],'sources':metadata,'deepdarkListings':deepdark_listings,
   'catalogueToken':hashlib.sha256('\0'.join(names).encode()).hexdigest()},'Public ransomware catalogues and claim metadata',warnings
 def tick(self,force=False):
  metadata=self.owner.cached(RANSOM_KEY).get('data',{}).get('sources',{});now=datetime.now(timezone.utc)
  def due(key,definition):
   try:return not metadata.get(key,{}).get('fetchedAt') or (now-parse_time(metadata[key]['fetchedAt'])).total_seconds()>=definition['ttl']
   except (ValueError,TypeError):return True
  needs_source=any(due(key,definition) for key,definition in SOURCES.items())
  return self.owner.schedule(RANSOM_KEY,lambda:self.load(force_claims=force),900,force or needs_source)
 def snapshot(self,force=False):
  record=self.tick(force);data=record.get('data',{});now=datetime.now(timezone.utc)
  claims=data.get('claims',[]);metadata=data.get('sources',{})
  history_known=any(metadata.get(key,{}).get('fetchedAt') for key in ['look-posts','look-recent'])
  counts=Counter(row['groupId'] for row in claims if now-timedelta(days=30)<=parse_time(row['discovered'])<=now)
  last={}
  for row in claims:
   if row['groupId'] not in last or row['discovered']>last[row['groupId']]:last[row['groupId']]=row['discovered']
  groups={}
  for key in GROUP_CATALOGUES:
   for name in data.get('providers',{}).get(key,[]):
    identifier=group_id(name)
    group=groups.setdefault(identifier,{'id':identifier,'name':name,'sources':[]})
    group['sources'].append(key)
  for row in claims:
   group=groups.setdefault(row['groupId'],{'id':row['groupId'],'name':row['group'],'sources':[]})
   if 'look-posts' not in group['sources']:group['sources'].append('look-posts')
  deepdark={group_id(row['name']):row for row in data.get('deepdarkListings',[])}
  for row in groups.values():
   listing=deepdark.get(row['id'])
   row.update({'claims30':counts[row['id']] if history_known else None,'lastObserved':last.get(row['id']),
    'currentCatalogue':'look-groups' in row['sources'],'archiveOnly':row['sources']==['watch-groups'],
    'deepdarkListed':bool(listing),'deepdarkReference':listing,
    'url':'https://www.ransomlook.io/group/'+quote(row['name'],safe='') if any(key.startswith('look-') for key in row['sources']) else listing['reference'] if listing else SOURCES['watch-groups']['home']})
  sources=[]
  for key,definition in SOURCES.items():
   meta=metadata.get(key,{})
   try:upstream_latest=parse_time(meta['upstreamLatest']).astimezone(timezone.utc).isoformat() if meta.get('upstreamLatest') else None
   except (ValueError,TypeError):upstream_latest=None
   try:stale=not meta.get('fetchedAt') or (now-parse_time(meta['fetchedAt'])).total_seconds()>=definition['ttl']
   except (TypeError,ValueError):stale=True
   state='cached' if meta.get('fetchedAt') and (meta.get('error') or record.get('error') or stale) else 'ready' if meta.get('fetchedAt') else 'loading' if record.get('updating') else 'unavailable'
   sources.append({'key':key,'name':definition['name'],'url':definition['home'],'role':definition['role'],
    'state':state,'fetchedAt':meta.get('fetchedAt'),'upstreamLatest':upstream_latest,'count':meta.get('count'),'listedRows':meta.get('listedRows'),'version':meta.get('version')})
  return {'checkedAt':now.isoformat(),'updating':record.get('updating',False),'groups':sorted(groups.values(),key=lambda row:row['name'].casefold()),
   'families':data.get('providers',{}).get('misp',[]),'claims':claims,'historyKnown':history_known,
   'catalogueKnown':any(data.get('providers',{}).get(key) for key in GROUP_CATALOGUES),
   'familiesKnown':bool(metadata.get('misp',{}).get('fetchedAt')),'sources':sources,
   'warnings':[*record.get('warnings',[]),*(['Refresh failed; saved ransomware data retained.'] if record.get('error') else [])],
   'coverage':{'initialClaimDays':90,'retentionDays':365,'claimCap':12000,'claimsSince':min((row['discovered'] for row in claims),default=None)}}
