"""Extract names and publisher labels from deepdarkCTI's public ransomware table."""
from __future__ import annotations
import re
from intel_status import plain_text

REPOSITORY='https://github.com/fastfire/deepdarkCTI'
SOURCE_FILE=REPOSITORY+'/blob/main/ransomware_gang.md'
SOURCE_RAW='https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/ransomware_gang.md'
# These are explicitly labelled site purposes, not inferred actor aliases.
SITE_SUFFIX=re.compile(r'\s*\((?:dark|deep|dark web|clear web|clearnet|clearweb|onion|i2p mirror|tor mirror|victims?\s+(?:request\s+)?(?:id\s*)?page|file server|support page|smtp server|collection data leaks)\)\s*$',re.I)

def name_text(value):
 value=re.sub(r'\[([^\]]+)\]\([^\n]*?\)',r'\1',value)
 return ' '.join(plain_text(value).replace('**','').replace('~~','').replace('`','').replace('\\|','|').split())[:120]

def parse_ransomware_table(body):
 if not isinstance(body,bytes) or len(body)>4*1024*1024:raise ValueError('deepdarkCTI source exceeds size limit')
 text=body.decode('utf-8');lines=text.splitlines()
 if len(lines)>10000:raise ValueError('deepdarkCTI source exceeds row limit')
 header=None;groups={};total_rows=0
 for number,line in enumerate(lines,1):
  if not line.lstrip().startswith('|'):continue
  cells=[part.strip() for part in re.split(r'(?<!\\)\|',line.strip().strip('|'))]
  if header is None:
   names=[name_text(cell).casefold() for cell in cells]
   if 'name' in names and 'status' in names:header=(names.index('name'),names.index('status'))
   continue
  if len(cells)<=max(header):continue
  raw_name=name_text(cells[header[0]])
  if not raw_name or re.fullmatch(r'[:\-\s]+',raw_name):continue
  # The table also links to tools and monitoring indexes; these are not gang names.
  lower=raw_name.casefold()
  if lower in {'name','ransomchats','ransomfeed','ransom db','ransomnews'} or lower.startswith(('ransomware group sites','ransomware groups monitoring tool')):continue
  if re.search(r'https?://|\.onion\b|\.i2p\b|magnet:|mailto:',raw_name,re.I):continue
  name=SITE_SUFFIX.sub('',raw_name).strip()
  if not name or not any(character.isalnum() for character in name):continue
  status=name_text(cells[header[1]]).upper()
  if not re.fullmatch(r'[A-Z0-9 _./-]{1,60}',status):status='NOT SUPPLIED'
  entry=groups.setdefault(name.casefold(),{'name':name,'labels':set(),'statuses':set(),'rows':0,'reference':SOURCE_FILE})
  entry['labels'].add(raw_name);entry['statuses'].add(status);entry['rows']+=1;total_rows+=1
 if header is None or not groups:raise ValueError('Expected deepdarkCTI Name/Status ransomware table')
 result=[]
 for row in groups.values():result.append({**row,'labels':sorted(row['labels'],key=str.casefold),'statuses':sorted(row['statuses'])})
 result.sort(key=lambda row:row['name'].casefold())
 return result,total_rows
