"""Actor distributions from dated public observations; never attack-attempt totals."""
from __future__ import annotations
import hashlib
from datetime import datetime,timedelta,timezone

from intel_status import parse_time
from ransomware_intel import canonical_name

DAYS={1,7,30,90,365}
MEASURES={'claims':'Public claim posts','reports':'Actor–report name matches','attempt_reports':'Actor matches in attempt-related reports'}


def timestamp(value):
 if not isinstance(value,str):return None
 try:return parse_time(value).astimezone(timezone.utc)
 except (TypeError,ValueError,OverflowError):return None


def aggregate_activity(actor_data,news_data,ransom_data,*,days=30,measure='claims',now=None,max_slices=7):
 if type(days) is not int or days not in DAYS:raise ValueError('Choose a window of 1, 7, 30, 90, or 365 days.')
 if not isinstance(measure,str) or measure not in MEASURES:raise ValueError('Choose claims, reports, or attempt_reports.')
 now=now or datetime.now(timezone.utc);start=now-timedelta(days=days)
 actors=actor_data.get('actors',{});rows={};claim_ids=set();report_ids=set();report_count=0;unmapped=0;attempt_reports=0;known_attempt_reports=0;attempt_unmapped=0
 def row_for(name):
  key=canonical_name(name)
  if not key:return None
  if key not in rows:rows[key]={'id':'AA-'+hashlib.sha256(key.encode()).hexdigest()[:16],'name':name[:160],'claims':0,'reports':0,'attempt_reports':0,'attempt_classified_reports':0,'examples':[]}
  return rows[key]
 def example(row,item):
  row['examples'].append(item)
 for claim in ransom_data.get('claims',[]):
  stamp=timestamp(claim.get('discovered'))
  if stamp is None or not start<=stamp<=now:continue
  identifier=claim.get('id') or (claim.get('group'),claim.get('title'),stamp.isoformat())
  if identifier in claim_ids:continue
  claim_ids.add(identifier)
  row=row_for(claim.get('group') or 'Unattributed claim')
  if row is None:continue
  row['claims']+=1
  example(row,{'kind':'Public operator claim','title':claim.get('title','Public claim post'),'url':claim.get('url'),'timestamp':stamp.isoformat(),'attemptLanguage':None})
 for report in news_data.get('stories',[]):
  stamp=timestamp(report.get('published'))
  if stamp is None or not start<=stamp<=now:continue
  identifier=report.get('url') or report.get('id')
  if not identifier or identifier in report_ids:continue
  report_ids.add(identifier);report_count+=1
  matches={};known_aliases=set()
  for actor_id in report.get('actorIds',[]):
   actor=actors.get(actor_id,{})
   name=actor.get('name') or actor_id
   if not isinstance(name,str):continue
   matches.setdefault(canonical_name(name),name)
   known_aliases.update(canonical_name(alias) for alias in [name,*actor.get('aliases',[])] if isinstance(alias,str))
  for name in report.get('ransomwareNames',[]):
   if isinstance(name,str) and canonical_name(name) and canonical_name(name) not in known_aliases:matches.setdefault(canonical_name(name),name)
  for name in report.get('otherNames',[]):
   if isinstance(name,str) and canonical_name(name) and canonical_name(name) not in known_aliases:matches.setdefault(canonical_name(name),name)
  flag=report.get('attemptLanguage')
  classified=type(flag) is bool
  if classified:known_attempt_reports+=1
  if flag is True:attempt_reports+=1
  if not matches:
   unmapped+=1
   if flag is True:attempt_unmapped+=1
  for name in matches.values():
   row=row_for(name)
   if row is None:continue
   row['reports']+=1
   if classified:row['attempt_classified_reports']+=1
   if flag is True:row['attempt_reports']+=1
   example(row,{'kind':report.get('source','Public report'),'title':report.get('title','Public threat report'),'url':report.get('url'),'timestamp':stamp.isoformat(),'attemptLanguage':flag if classified else None})
 ordered=sorted(rows.values(),key=lambda row:(-row[measure],row['name'].casefold()))
 selected=[row for row in ordered if row[measure]>0];total=sum(row[measure] for row in selected)
 # A single source row or article cannot contribute twice to the same name.
 for row in ordered:
  row['examples']=[item for item in row['examples'] if (item['kind']=='Public operator claim' if measure=='claims' else item['kind']!='Public operator claim' and (measure!='attempt_reports' or item['attemptLanguage'] is True))]
  row['examples'].sort(key=lambda item:item['timestamp'],reverse=True)
  row['exampleCount']=len(row['examples']);row['examples']=row['examples'][:12]
  row['value']=row[measure];row['percent']=row[measure]/total*100 if total else 0
 segments=[]
 for row in selected[:max_slices]:segments.append({'id':row['id'],'name':row['name'],'value':row['value'],'percent':row['percent'],'actorIds':[row['id']]})
 if len(selected)>max_slices:
  others=selected[max_slices:];value=sum(row['value'] for row in others)
  segments.append({'id':'other-actors','name':'Other observed names','value':value,'percent':value/total*100,'actorIds':[row['id'] for row in others]})
 return {'days':days,'measure':measure,'unit':MEASURES[measure],'windowStart':start.isoformat(),'windowEnd':now.isoformat(),
  'total':total,'observedActors':len(selected),'rows':ordered,'segments':segments,
  'counts':{'claimPosts':len(claim_ids),'publicReports':report_count,'reportsWithoutActorNames':unmapped,'attemptRelatedReports':attempt_reports,
   'attemptRelatedReportsWithoutNames':attempt_unmapped,'reportsCheckedForAttemptLanguage':known_attempt_reports,
   'reportsWithoutAttemptClassification':report_count-known_attempt_reports,'attackAttempts':None},
  'methodology':{'activity':'Dated public reports and claim posts in the selected window; catalogue availability labels are excluded.',
   'reports':'One count per distinct actor name per report. A report can name several actors; aliases may remain separate.',
   'attempts':'Attempt-related reports contain attempt wording in available feed text, including background or negated wording. These are report counts, not observed attack attempts.',
   'claims':'Public operator claim posts are not independently confirmed incidents.'}}


class ActorActivity:
 def __init__(self,owner):self.owner=owner
 def snapshot(self,days='30',measure='claims'):
  if not isinstance(days,(str,int)) or isinstance(days,bool) or str(days) not in {str(value) for value in DAYS}:raise ValueError('Choose a window of 1, 7, 30, 90, or 365 days.')
  if not isinstance(measure,str) or measure not in MEASURES:raise ValueError('Choose claims, reports, or attempt_reports.')
  actors,news=self.owner.threat.tick(False)
  ransom=self.owner.cached('threat-ransomware-v1');now=datetime.now(timezone.utc)
  with self.owner.lock:ransom['updating']='threat-ransomware-v1' in self.owner.jobs
  result=aggregate_activity(actors.get('data',{}),news.get('data',{}),ransom.get('data',{}),days=int(days),measure=measure,now=now)
  metadata=ransom.get('data',{}).get('sources',{})
  claim_known=any(metadata.get(key,{}).get('fetchedAt') for key in ['look-posts','look-recent'])
  news_known=bool(news.get('fetchedAt'));checked=result['counts']['reportsCheckedForAttemptLanguage']
  available=claim_known if measure=='claims' else news_known and (measure!='attempt_reports' or not result['counts']['publicReports'] or checked>0)
  def state(known,record,ttl):
   if not known:return 'loading' if record.get('updating') else 'unavailable'
   stamp=timestamp(record.get('fetchedAt'))
   return 'cached' if record.get('error') or not stamp or (now-stamp).total_seconds()>=ttl else 'ready'
  claim_meta=[metadata.get(key,{}) for key in ['look-posts','look-recent']]
  claim_stamps=[item.get('fetchedAt') for item in claim_meta if timestamp(item.get('fetchedAt'))]
  claim_stamp=min(claim_stamps,key=timestamp) if claim_stamps else None
  claim_errors=any(item.get('error') or not item.get('fetchedAt') for item in claim_meta)
  sources={'claims':{'state':state(claim_known,{**ransom,'fetchedAt':claim_stamp},900),'fetchedAt':claim_stamp},
   'reports':{'state':state(news_known,news,900),'fetchedAt':news.get('fetchedAt')}}
  if claim_known and claim_errors:sources['claims']['state']='cached'
  if news_known and any(item.get('error') for item in news.get('data',{}).get('feeds',{}).values()):sources['reports']['state']='cached'
  result.update({'available':available,'checkedAt':now.isoformat(),'sources':sources,
   'updating':bool(news.get('updating') or ransom.get('updating') or news.get('ransomwareMatching') or (news_known and news.get('data',{}).get('attemptSchema')!=1)),
   'warnings':[*news.get('warnings',[]),*ransom.get('warnings',[])]})
  return result
