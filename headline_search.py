"""Cross-source public headline search with bounded, on-demand external enrichment."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

from intel_status import CVE_PATTERN, KEV_URL, parse_time, plain_text, fetch_bytes
from cve_lookup import normalize_nvd, normalize_registry

NEWS_URL = 'https://news.google.com/rss/search'
MAX_TOPICS = 32
ENRICH_LIMIT = 6
RESULT_LIMITS = {'news':120,'advisory':120,'cve':100}
TTL = 900


def stamp(): return datetime.now(timezone.utc).isoformat()


def safe_url(value):
    try:
        url = urllib.parse.urlsplit(value)
        return isinstance(value,str) and len(value)<=4096 and not re.search(r'[\s\\\x00-\x1f\x7f]',value) and url.scheme in {'http','https'} and bool(url.hostname) and not url.username and not url.password
    except (ValueError,TypeError): return False


def terms(value):
    return ' '.join(re.findall(r'[^\W_]+',unicodedata.normalize('NFKC',str(value)).casefold()))


def query(value):
    if not isinstance(value,str) or any(unicodedata.category(c).startswith('C') for c in value): raise ValueError('Enter a headline, product, campaign name or CVE.')
    value=' '.join(unicodedata.normalize('NFKC',value).split())
    if not 2<=len(value)<=160 or not terms(value): raise ValueError('Use a search phrase of 2–160 characters.')
    return value


def matches(needle,value):
    haystack=terms(value)
    return all(word in haystack.split() for word in terms(needle).split())


def date(value):
    try: return parse_time(value).astimezone(timezone.utc)
    except (ValueError,TypeError,AttributeError,OverflowError): return None


def google_news(body):
    if len(body)>4*1024*1024 or b'<!DOCTYPE' in body.upper() or b'<!ENTITY' in body.upper(): raise ValueError('Unsupported news feed.')
    root=ET.fromstring(body)
    if root.tag!='rss': raise ValueError('Expected a public RSS response.')
    rows=[];now=datetime.now(timezone.utc)
    for item in root.findall('./channel/item')[:100]:
        source=item.find('source');publisher=plain_text(source.text or '')[:120] if source is not None else 'Google News publisher'
        title=plain_text(item.findtext('title',''))[:500];url=item.findtext('link','').strip()
        if publisher and title.casefold().endswith((' - '+publisher).casefold()): title=title[:-len(publisher)-3].strip()
        try: published=parsedate_to_datetime(item.findtext('pubDate','')).astimezone(timezone.utc)
        except (ValueError,TypeError,AttributeError,OverflowError): continue
        if not title or not safe_url(url) or urllib.parse.urlsplit(url).hostname!='news.google.com' or published>now+timedelta(minutes=5): continue
        rows.append({'kind':'news','title':title,'url':url,'source':publisher,'published':published.isoformat(),'cves':sorted(set(CVE_PATTERN.findall((title+' '+plain_text(item.findtext('description',''))).upper()))),
                     'products':[],'via':'Google News search','aggregated':True,'collectedAt':stamp()})
    return rows


def cve_row(identifier,record,authority,link):
    ratings=record.get('ratings',[])
    values=[r['score'] for r in ratings if isinstance(r.get('score'),(int,float)) and not isinstance(r.get('score'),bool)]
    return {'kind':'cve','cve':identifier,'cves':[identifier],'title':record.get('title') or identifier,'description':record.get('description','')[:1800],
            'published':record.get('published'),'products':record.get('products',[])[:20], 'score':max(values) if values else None,
            'source':authority,'url':link,'recordStatus':record.get('recordStatus'),'ratings':ratings[:8]}


class HeadlineSearch:
    def __init__(self,owner):
        self.owner=owner;self.lock=threading.RLock();self.topics=OrderedDict();self.index=None;self.index_at=0

    def public_index(self):
        with self.lock:
            if self.index is not None and time.monotonic()-self.index_at<60: return self.index
            names={'kev','news','threat-news-v1'}
            for path in self.owner.cache_root.glob('*.json'):
                if re.fullmatch(r'(?:advisories|nvd)-\d{4}-\d{2}\.json',path.name): names.add(path.stem)
            with self.owner.lock:
                names.update(key for key in self.owner.records if re.fullmatch(r'(?:advisories|nvd)-\d{4}-\d{2}',key))
            news=[];advisories=[];cves=[];kev={};sources=[]
            for key in sorted(names):
                record=self.owner.cached(key);data=record.get('data',{});fetched=record.get('fetchedAt')
                if not fetched: continue
                sources.append({'name':key,'fetchedAt':fetched,'state':'cached' if record.get('error') else 'collected'})
                if key in {'news','threat-news-v1'}:
                    for item in data.get('stories',[]):
                        if safe_url(item.get('url')): news.append({**item,'kind':'news','collectedAt':fetched,'via':'Collected public feed','aggregated':False})
                elif key=='kev':
                    for row in data.get('entries',[]):
                        identifier=row.get('cveID','')
                        if CVE_PATTERN.fullmatch(identifier): kev[identifier]=row
                elif key.startswith('advisories-'):
                    advisories.extend({**item,'kind':'advisory','collectedAt':fetched} for item in data.get('entries',[]) if safe_url(item.get('url')))
                else:
                    for item in data.get('entries',[]):
                        cves.append({**item,'kind':'cve','title':item.get('cve',''),'cves':[item.get('cve','')],'source':'NVD collected record','collectedAt':fetched})
            self.index={'news':news,'advisories':advisories,'cves':cves,'kev':kev,'sources':sources,'indexedAt':stamp()};self.index_at=time.monotonic()
            return self.index

    def snapshot(self,value,refresh=False):
        value=query(value)
        if type(refresh) is not bool: raise ValueError('Refresh must be true or false.')
        key=terms(value);now=time.monotonic()
        with self.lock:
            if key not in self.topics:
                while len(self.topics)>=MAX_TOPICS:
                    old=next((name for name,item in self.topics.items() if not item.get('running')),None)
                    if old is None: raise ValueError('Public searches are busy. Try again shortly.')
                    self.topics.pop(old)
                self.topics[key]={'query':value,'data':{},'attempt':float('-inf'),'updated':0,'running':False}
            entry=self.topics[key];self.topics.move_to_end(key)
            due=refresh or now-entry['updated']>=TTL
            capacity=sum(item['running'] for item in self.topics.values())<2
            if not entry['running'] and due and now-entry['attempt']>=60 and capacity:
                entry.update(running=True,attempt=now)
                threading.Thread(target=self._load,args=(key,value),daemon=True,name='public-headline-search').start()
            external=copy.deepcopy(entry['data']);updating=entry['running'] or (due and capacity is False)
            phase='headlines' if entry['running'] else 'waiting' if updating else 'complete'
        result=self.consolidate(value,external)
        result.update({'query':value,'checkedAt':stamp(),'updating':updating,'phase':external.get('phase',phase)})
        return result

    def _publish(self,key,data):
        with self.lock:
            if key in self.topics: self.topics[key]['data']=copy.deepcopy(data)

    def _load(self,key,value):
        with self.lock: previous=copy.deepcopy(self.topics[key]['data'])
        data={'news':previous.get('news',[]),'cves':previous.get('cves',[]),'sources':[],'phase':'headlines'}
        try:
            url=NEWS_URL+'?'+urllib.parse.urlencode({'q':value,'hl':'en-US','gl':'US','ceid':'US:en'})
            try:
                data['news']=google_news(fetch_bytes(url,timeout=15));state='ready';fetched=stamp()
            except Exception:
                state='cached' if data['news'] else 'unavailable';fetched=next((row.get('fetchedAt') for row in previous.get('sources',[]) if row['id']=='google-news'),None)
            data['sources'].append({'id':'google-news','name':'Google News headline search','state':state,'fetchedAt':fetched,'url':url,'limit':100})
            data['sources'].append({'id':'nvd','name':'NVD keyword search','state':'loading','fetchedAt':None,'url':'https://nvd.nist.gov/vuln/search/results?'+urllib.parse.urlencode({'query':value,'search_type':'all'})})
            self._publish(key,data)
            try:
                response=self.owner.nvd_request({'keywordSearch':value,'resultsPerPage':30})
                if not isinstance(response.get('vulnerabilities'),list): raise ValueError('Invalid NVD response.')
                found=[]
                for item in response['vulnerabilities'][:30]:
                    raw=item.get('cve',{});identifier=raw.get('id','')
                    if CVE_PATTERN.fullmatch(identifier):found.append(cve_row(identifier,normalize_nvd(raw),'NVD keyword search','https://nvd.nist.gov/vuln/detail/'+identifier))
                # Retain exact-CVE enrichment for this topic while the new request is running.
                data['cves']=[row for row in data['cves'] if row.get('source')!='NVD keyword search']+found
                data['sources'][-1].update(state='ready',fetchedAt=stamp(),total=response.get('totalResults'),returned=len(found))
            except Exception:
                data['sources'][-1].update(state='cached' if any(row.get('source')=='NVD keyword search' for row in data['cves']) else 'unavailable',fetchedAt=next((row.get('fetchedAt') for row in previous.get('sources',[]) if row['id']=='nvd'),None))
            data['phase']='cve-records';self._publish(key,data)
            seeds=self.seed_ids(value,self.public_index(),data)
            ranked=[identifier for identifier,count in sorted(seeds.items(),key=lambda item:(-item[1],item[0]))[:ENRICH_LIMIT]]
            data['enrichment']={'discovered':len(seeds),'requested':ranked}
            def enrich(identifier):
                endpoint='https://cveawg.mitre.org/api/cve/'+identifier
                try:
                    raw=json.loads(fetch_bytes(endpoint,timeout=12))
                    if raw.get('cveMetadata',{}).get('cveId')!=identifier: raise ValueError('CVE ID mismatch.')
                    normalized=normalize_registry(raw)
                    return cve_row(identifier,normalized,'CVE Program / publishing CNA','https://www.cve.org/CVERecord?id='+identifier),{'id':'cve:'+identifier,'name':identifier+' · CVE Program','state':'ready','fetchedAt':stamp(),'url':endpoint}
                except Exception:
                    old=next((row for row in data['cves'] if row.get('cve')==identifier and row.get('source')=='CVE Program / publishing CNA'),None)
                    return old,{'id':'cve:'+identifier,'name':identifier+' · CVE Program','state':'cached' if old else 'unavailable','fetchedAt':old.get('collectedAt') if old else None,'url':endpoint}
            if ranked:
                with ThreadPoolExecutor(max_workers=3) as pool:
                    for record,source in pool.map(enrich,ranked):
                        data['sources'].append(source)
                        if record:
                            record['collectedAt']=source['fetchedAt'];data['cves']=[row for row in data['cves'] if (row.get('cve'),row.get('source'))!=(record['cve'],record['source'])];data['cves'].append(record)
            data['phase']='complete';self._publish(key,data)
        except Exception:
            data['phase']='complete'
            for source in data['sources']:
                if source.get('state')=='loading':source['state']='unavailable'
            data['warning']='Some public sources could not finish. Available source records are retained.'
            self._publish(key,data)
        finally:
            with self.lock:
                if key in self.topics:self.topics[key].update(running=False,updated=time.monotonic())

    def seed_ids(self,value,index,external):
        seeds=Counter(CVE_PATTERN.findall(value.upper()))
        for row in [*index['news'],*index['advisories'],*index['cves'],*external.get('news',[]),*external.get('cves',[])]:
            if matches(value,' '.join(str(row.get(field,'')) for field in ['title','description','cve','products'])) or row.get('source')=='NVD keyword search':
                seeds.update(set(identifier.upper() for identifier in row.get('cves',[]) if CVE_PATTERN.fullmatch(identifier.upper())))
        for identifier,row in index['kev'].items():
            if matches(value,' '.join(str(row.get(field,'')) for field in ['vulnerabilityName','shortDescription','vendorProject','product','cveID'])):seeds[identifier]+=1
        return seeds

    def consolidate(self,value,external):
        index=self.public_index();seeds=self.seed_ids(value,index,external)
        ids=set(sorted(seeds,key=lambda identifier:(identifier not in index['kev'],-seeds[identifier],identifier))[:RESULT_LIMITS['cve']])
        results={};cve_groups={};urls={}
        def direct(row):return matches(value,' '.join(str(row.get(field,'')) for field in ['title','description','cve','products']))
        def add(row,external_news=False):
            if not safe_url(row.get('url')):return
            cv=set(row.get('cves',[]));matched=direct(row);related=sorted(ids&cv)
            if not matched and not related and not external_news:return
            title=row.get('title','');publisher=row.get('source','Public source')
            published=date(row.get('published'))
            identity=(row['kind'],terms(title),re.sub(r'\W','',publisher.casefold()),published.date().isoformat() if published else None) if row['kind']=='news' else (row['kind'],row['url'].split('#')[0])
            identity=urls.get(row['url'],identity);urls[row['url']]=identity
            reason='Search phrase in source metadata' if matched else 'Shares CVE '+', '.join(related) if related else 'Returned by external headline search'
            candidate={**row,'title':title,'matchedCves':related,'matchReason':reason,'directMatch':matched,'links':[{'url':row['url'],'label':'Open via Google News' if row.get('aggregated') else 'Open original source'}]}
            existing=results.get(identity)
            if existing:
                if row['url'] not in {item['url'] for item in existing['links']}:existing['links'].extend(candidate['links'])
                existing['cves']=sorted(set(existing.get('cves',[]))|cv);existing['matchedCves']=sorted(set(existing['matchedCves'])|set(related))
                if existing.get('aggregated') and not row.get('aggregated'):existing.update(url=row['url'],aggregated=False,via=row.get('via'))
            else:results[identity]=candidate
        external_urls={row['url'] for row in external.get('news',[])}
        for row in [*index['news'],*external.get('news',[])]:add(row,row.get('url') in external_urls)
        for row in index['advisories']:add(row)
        for row in [*index['cves'],*external.get('cves',[])]:
            identifier=row.get('cve')
            if not identifier or identifier not in ids:continue
            group=cve_groups.setdefault(identifier,{'kind':'cve','id':identifier,'cve':identifier,'cves':[identifier],'title':identifier,'description':'','products':[],'score':None,'ratings':[],'links':[],'published':None,'source':'Public vulnerability records','recordStatus':None})
            if row.get('description') and (not group['description'] or row.get('source')=='CVE Program / publishing CNA'):group['description']=row['description'][:1800]
            if row.get('title') and row['title']!=identifier:group['title']=identifier+' · '+row['title']
            group['products']=sorted(set(group['products'])|set(row.get('products',[])))[:30]
            rating={'score':row.get('score'),'authority':row.get('source')}
            if isinstance(rating['score'],(int,float)) and not isinstance(rating['score'],bool) and rating not in group['ratings']:group['ratings'].append(rating)
            group['score']=max((r['score'] for r in group['ratings']),default=None)
            if safe_url(row.get('url')) and row['url'] not in {r['url'] for r in group['links']}:group['links'].append({'url':row['url'],'label':row['source']})
            group['published']=group['published'] or row.get('published');group['recordStatus']=row.get('recordStatus') or group['recordStatus']
        for identifier in ids:
            entry=index['kev'].get(identifier)
            if entry:
                group=cve_groups.setdefault(identifier,{'kind':'cve','id':identifier,'cve':identifier,'cves':[identifier],'title':identifier+' · '+entry.get('vulnerabilityName',''),'description':'','products':[],'score':None,'ratings':[],'links':[],'published':None})
                if not group['description']:group['description']=entry.get('shortDescription','')[:1800]
                group['products']=sorted(set(group['products'])|{entry.get('vendorProject','')+' · '+entry.get('product','')})
                group['kev']={'dateAdded':entry.get('dateAdded'),'dueDate':entry.get('dueDate'),'ransomware':entry.get('knownRansomwareCampaignUse'),'url':KEV_URL}
        for identifier in ids-cve_groups.keys():
            cve_groups[identifier]={'kind':'cve','id':identifier,'cve':identifier,'cves':[identifier],'title':identifier,'description':'CVE identifier mentioned in a matching source. Open CVE lookup for authoritative details.','products':[],'score':None,'ratings':[],'links':[],'published':None,'recordStatus':None}
        for identifier,group in cve_groups.items():
            group['url']='https://www.cve.org/CVERecord?id='+identifier
            group['matchReason']='CVE mentioned in matching source metadata; review the linked evidence'
            group['evidence']=[{'title':row['title'],'url':row['url'],'source':row['source']} for row in results.values() if identifier in row.get('cves',[])][:8]
            group['kevStatus']='listed' if identifier in index['kev'] else 'not-listed-in-collected-catalogue' if index['kev'] else 'unavailable'
        rows=list(results.values())+list(cve_groups.values())
        for row in rows:
            row['id']=row.get('id') or hashlib.sha256((row['kind']+'\0'+row['url']).encode()).hexdigest()[:20]
            row['kevMatches']=sorted(set(row.get('cves',[]))&index['kev'].keys())
            row['urgent']=bool(row.get('kev') or row['kevMatches'] or (isinstance(row.get('score'),(int,float)) and row['score']>=9) or str(row.get('severity','')).casefold()=='critical')
            row['published']=row.get('published') or None
        rows.sort(key=lambda row:(bool(row.get('directMatch')),date(row.get('published')) or datetime.min.replace(tzinfo=timezone.utc)),reverse=True)
        matched_totals=Counter(row['kind'] for row in rows);used=Counter();limited=[]
        for row in rows:
            if used[row['kind']]<RESULT_LIMITS[row['kind']]:limited.append(row);used[row['kind']]+=1
        counts={'news':used['news'],'advisories':used['advisory'],'cves':used['cve'],'kev':sum(bool(row.get('kev')) for row in cve_groups.values())}
        return {'results':limited,'counts':counts,'cves':sorted(cve_groups),'products':sorted({product for row in cve_groups.values() for product in row['products']})[:30],
                'sources':external.get('sources',[]),'enrichment':external.get('enrichment',{'discovered':len(ids),'requested':[]}),
                'coverage':{'indexedAt':index['indexedAt'],'collectedSources':index['sources'],'newsIndexed':len(index['news']),'advisoriesIndexed':len(index['advisories']),'cveRecordsIndexed':len(index['cves']),'kevCatalogueLoaded':bool(index['kev']),'matchedTotals':dict(matched_totals),'limits':RESULT_LIMITS},
                'notice':'Public source metadata only. CVE mentions link related records; they do not prove an actor exploited a CVE or that a deployment is affected. The consolidated view shows up to 120 news records, 120 advisories and 100 CVE IDs. External searches collect up to 100 headlines and 30 NVD keyword matches; exact-CVE enrichment is limited to six IDs.'}
