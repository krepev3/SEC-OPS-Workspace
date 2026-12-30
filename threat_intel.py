"""Public ATT&CK group profiles and rolling, evidence-labelled threat reporting."""
from __future__ import annotations

import hashlib
import json
import queue
import re
import threading
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from intel_status import KEV_URL, plain_text, parse_time
from ransomware_intel import GROUP_CATALOGUES, RANSOM_KEY, RansomwareIntel, group_id
from threat_daily import DailyBriefings

ATTACK_URL = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
ATTACK_HOME = 'https://attack.mitre.org/groups/'
ACTOR_KEY, NEWS_KEY = 'threat-actors-v1', 'threat-news-v1'
FEEDS = {
    'cisa': ('CISA advisories', 'Government advisory', 'https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml'),
    'microsoft': ('Microsoft Threat Intelligence', 'Researcher report', 'https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/'),
    'google': ('Google Threat Intelligence', 'Researcher report', 'https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v'),
    'unit42': ('Unit 42', 'Researcher report', 'https://unit42.paloaltonetworks.com/feed/'),
    'eset': ('ESET WeLiveSecurity', 'Researcher report', 'https://www.welivesecurity.com/en/rss/feed/'),
    'bleeping': ('BleepingComputer', 'News report', 'https://www.bleepingcomputer.com/feed/'),
    'securityweek': ('SecurityWeek', 'News report', 'https://www.securityweek.com/feed/'),
    'hackernews': ('The Hacker News', 'News report', 'https://feeds.feedburner.com/TheHackersNews'),
}
CVE_RE = re.compile(r'\bCVE-\d{4}-\d{4,19}\b', re.I)
CVE_MENTION_RE = re.compile(r'\bCVE(?:-|\s+)(\d{4})-(\d{4,19})\b', re.I)
TECHNIQUE_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
GROUP_RE = re.compile(r'G\d{4}')
THREAT_RE = re.compile(r'\b(?:APT\d+|UNC\d+|hackers?|threat actors?|espionage|ransomware|phishing|intrusions?|malware|cyberattacks?|cyber attacks?|breaches?|botnets?|exploit\w*|hacktivis\w*)\b', re.I)
UNKNOWN_NAMES_RE = re.compile(r'\b(?:APT\s?\d{1,3}|UNC\d{3,5}|TA\d{3,5}|Storm-\d{4}|DEV-\d{4})\b', re.I)
ATTEMPT_WORDING_RE = re.compile(r'\b(?:attack|exploit(?:ation)?|intrusion|compromise|phishing|login|authentication)\s+attempts?\b|\battempt(?:ed|ing|s)?\s+(?:to\s+)?(?:exploit|compromise|breach|infiltrate|hack|steal)\b|\battempted\s+(?:attacks?|intrusions?|exploitation|compromises?)\b', re.I)
RANSOMWARE_MATCHER_VERSION = 3
PRODUCTS = {
    'Fortinet / FortiOS': r'\bForti(?:net|Gate|OS|Manager|Proxy|Client)\b',
    'Cisco / Cisco ISE': r'\bCisco\b|\bIdentity Services Engine\b',
    'Microsoft Windows': r'\bWindows\b',
    'Microsoft IIS / ASP.NET / .NET': r'\bIIS\b|\bASP\.NET\b|(?<!\w)\.NET\b',
    'Microsoft Exchange': r'\bMicrosoft Exchange\b|\bExchange (?:Server|Online)\b|\bProxy(?:Shell|Logon)\b',
    'Microsoft SharePoint': r'\bSharePoint\b', 'Microsoft Entra / Azure AD': r'\bEntra\b|\bAzure AD\b',
    'Microsoft 365 / Office': r'\bMicrosoft 365\b|\bOffice 365\b|\bMicrosoft Office\b',
    'Linux': r'\bLinux\b', 'Ubuntu': r'\bUbuntu\b', 'Debian / Kali': r'\bDebian\b|\bKali Linux\b',
    'Red Hat / Oracle Linux': r'\bRed Hat\b|\bRHEL\b|\bOracle Linux\b',
    'VMware / vSphere / ESXi': r'\bVMware\b|\bvSphere\b|\bESXi\b',
    'Citrix / NetScaler': r'\bCitrix\b|\bNetScaler\b', 'Ivanti': r'\bIvanti\b|\bPulse Secure\b',
    'Palo Alto / PAN-OS': r'\bPalo Alto\b|\bPAN-OS\b|\bGlobalProtect\b',
    'SonicWall': r'\bSonicWall\b', 'Juniper': r'\bJuniper\b|\bJunos\b', 'F5 / BIG-IP': r'\bF5\b|\bBIG-IP\b',
    'WordPress': r'\bWordPress\b', 'Apache / Tomcat': r'\bApache\b|\bTomcat\b', 'PHP': r'\bPHP\b',
    'Chrome / Chromium': r'\bChrome\b|\bChromium\b', 'Firefox': r'\bFirefox\b',
    'Android': r'\bAndroid\b', 'Apple iOS / iPadOS': r'\biOS\b|\biPadOS\b', 'Apple macOS': r'\bmacOS\b|\bMac OS\b',
    'AWS': r'\bAWS\b|\bAmazon Web Services\b', 'Azure': r'\bAzure\b', 'Google Cloud': r'\bGoogle Cloud\b|\bGCP\b',
    'Kubernetes / Docker': r'\bKubernetes\b|\bDocker\b', 'GitHub / GitLab': r'\bGitHub\b|\bGitLab\b',
    'npm / PyPI': r'\bnpm\b|\bPyPI\b', 'SAP': r'\bSAP\b', 'Oracle': r'\bOracle\b',
}
REGIONS = {
    'Americas': r'\b(?:United States|U\.S\.|USA|Canada|Canadian|Brazil|Brazilian|Mexico|Mexican|Argentina|Chile|Colombia|Latin America|North America|South America)\b',
    'Europe': r'\b(?:Europe\w*|United Kingdom|UK|Britain|British|Germany|German|France|French|Ukraine|Ukrainian|Russia|Russian|Poland|Polish|Italy|Italian|Spain|Spanish|Netherlands|Dutch|Sweden|Norway|Finland|Romania|Baltic|Turkey|Turkish)\b',
    'Asia-Pacific': r'\b(?:Asia\w*|Pacific|China|Chinese|Taiwan\w*|Japan\w*|Korea\w*|DPRK|India\w*|Pakistan\w*|Malaysia\w*|Singapore\w*|Indonesia\w*|Philippine\w*|Vietnam\w*|Thailand|Thai|Hong Kong|Australia\w*|New Zealand|Bangladesh|Mongolia\w*)\b',
    'Middle East': r'\b(?:Middle East|Iran\w*|Israel\w*|Saudi\w*|UAE|United Arab Emirates|Lebanon|Lebanese|Syria\w*|Iraq\w*|Jordan\w*|Qatar\w*|Kuwait\w*)\b',
    'Africa': r'\b(?:Africa\w*|Nigeria\w*|Kenya\w*|Egypt\w*|Morocco\w*|Tunisia\w*|Ethiopia\w*|Ghana\w*|Algeria\w*)\b',
}
BEHAVIORS = {
    'Phishing / social engineering': r'\bphishing\b|\bsocial engineering\b|\bspearphish\w*',
    'Credential theft / account abuse': r'\bcredential\w*\b|\bstolen accounts?\b|\baccount takeover\b|\bpassword spray\w*',
    'Vulnerability exploitation': r'\bexploit\w*\b|\bzero.day\b',
    'Malware delivery': r'\bmalware\b|\bdropper\b|\bbackdoor\b',
    'Command / script execution': r'\bPowerShell\b|\bshell scripts?\b|\bcommand execution\b',
    'Persistence': r'\bpersistence\b|\bbootkit\b|\brootkit\b',
    'Data theft / exfiltration': r'\bexfiltrat\w*|\bdata theft\b|\bdata stealing\b',
    'Ransomware / extortion': r'\bransomware\b|\bextortion\b',
    'Supply chain compromise': r'\bsupply.chain\b', 'DDoS': r'\bDDoS\b|\bdenial.of.service\b',
}
PATTERNS = {key: [(label, re.compile(pattern, re.I)) for label, pattern in values.items()]
            for key, values in [('products', PRODUCTS), ('regions', REGIONS), ('behaviors', BEHAVIORS)]}


def cve_mentions(text):
    return sorted({f'CVE-{year}-{number}' for year, number in CVE_MENTION_RE.findall(text)})


def clean(value, limit=1200):
    value = str(value or '')
    value = re.sub(r'\(Citation:[^)]*\)', '', value)
    value = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', value)
    return plain_text(value)[:limit]


def safe_url(value):
    if not isinstance(value, str) or re.search(r'[\s\\\x00-\x1f\x7f]', value):
        return False
    try:
        parsed = urllib.parse.urlsplit(value)
        return parsed.scheme in {'http', 'https'} and bool(parsed.hostname) and parsed.username is None and parsed.password is None
    except ValueError:
        return False


def references(obj):
    found = {}
    for ref in obj.get('external_references', []):
        if safe_url(ref.get('url')):
            found[ref['url']] = {'title': clean(ref.get('description') or ref.get('source_name') or 'Source', 180), 'url': ref['url']}
    return list(found.values())[:20]


def mitre_id(obj, pattern):
    return next((ref['external_id'] for ref in obj.get('external_references', [])
                 if ref.get('source_name') == 'mitre-attack' and re.fullmatch(pattern, ref.get('external_id', ''))), None)


def normalize_attack(bundle):
    if not isinstance(bundle, dict) or not isinstance(bundle.get('objects'), list):
        raise ValueError('Expected an ATT&CK STIX bundle')
    latest = {}
    for item in bundle['objects']:
        if isinstance(item, dict) and isinstance(item.get('id'), str):
            previous = latest.get(item['id'])
            if previous is None or item.get('modified', '') >= previous.get('modified', ''):
                latest[item['id']] = item
    active = {key: item for key, item in latest.items() if not item.get('revoked') and not item.get('x_mitre_deprecated')}
    actors, techniques, software, versions = {}, {}, {}, []
    for key, item in active.items():
        kind = item.get('type')
        if kind == 'intrusion-set' and (identifier := mitre_id(item, r'G\d{4}')):
            actors[key] = {'id': identifier, 'name': clean(item.get('name'), 160),
                           'aliases': sorted({clean(alias, 120) for alias in item.get('aliases', []) if isinstance(alias, str)}, key=str.casefold),
                           'description': clean(item.get('description'), 6000), 'modified': item.get('modified'),
                           'url': f'https://attack.mitre.org/groups/{identifier}/', 'references': references(item),
                           'techniques': [], 'software': []}
        elif kind == 'attack-pattern' and (identifier := mitre_id(item, r'T\d{4}(?:\.\d{3})?')):
            techniques[key] = {'id': identifier, 'name': clean(item.get('name'), 180),
                               'url': 'https://attack.mitre.org/techniques/' + identifier.replace('.', '/') + '/',
                               'tactics': sorted({clean(phase.get('phase_name'), 80) for phase in item.get('kill_chain_phases', []) if phase.get('kill_chain_name') == 'mitre-attack'}),
                               'platforms': sorted({clean(platform, 80) for platform in item.get('x_mitre_platforms', [])})}
        elif kind in {'malware', 'tool'} and (identifier := mitre_id(item, r'S\d{4}')):
            software[key] = {'id': identifier, 'name': clean(item.get('name'), 160), 'type': kind,
                             'url': f'https://attack.mitre.org/software/{identifier}/'}
        elif kind == 'x-mitre-collection':
            versions.append(clean(item.get('x_mitre_version'), 30))
    for item in active.values():
        if item.get('type') != 'relationship' or item.get('relationship_type') != 'uses' or item.get('source_ref') not in actors:
            continue
        actor, target = actors[item['source_ref']], item.get('target_ref')
        if target in techniques:
            actor['techniques'].append({**techniques[target], 'procedure': clean(item.get('description'), 1600), 'references': references(item)})
        elif target in software:
            actor['software'].append({**software[target], 'references': references(item)})
    if not actors or not techniques:
        raise ValueError('No usable ATT&CK groups or techniques')
    for actor in actors.values():
        # A STIX bundle can contain several source relationships for the same target.
        actor['techniques'] = sorted({row['id']: row for row in actor['techniques']}.values(), key=lambda row: row['id'])
        actor['software'] = sorted({row['id']: row for row in actor['software']}.values(), key=lambda row: row['name'].casefold())
        actor['platforms'] = sorted({platform for technique in actor['techniques'] for platform in technique['platforms']})
        actor['cves'] = cve_mentions(' '.join(technique['procedure'] for technique in actor['techniques']))
    return {'schema': 1, 'actors': {actor['id']: actor for actor in actors.values()},
            'techniques': {row['id']: {'id': row['id'], 'name': row['name'], 'url': row['url']} for row in techniques.values()},
            'version': next(iter(versions), None)}


def actor_matcher(actors):
    terms = {}
    # Broad aliases (e.g. an ordinary word such as "admin") would create spurious attribution.
    ignored = {'admin', 'team', 'dragon', 'group', 'shell', 'apt', 'menu', 'cloud', 'magic', 'patchwork', 'transparent tribe'}
    for actor in actors.values():
        for term in [actor['name'], *actor.get('aliases', [])]:
            if term.casefold() in ignored or (len(term) < 6 and not re.fullmatch(r'(?:APT|FIN|TA)\d+', term, re.I)):
                continue
            terms.setdefault(term.casefold(), set()).add(actor['id'])
    if not terms:
        return None, {}
    pattern = re.compile(r'(?<!\w)(?:' + '|'.join(re.escape(term) for term in sorted(terms, key=len, reverse=True)) + r')(?!\w)', re.I)
    return pattern, terms


def feed_date(value):
    try:
        return parse_time(value)
    except (ValueError, TypeError):
        parsed = parsedate_to_datetime(value)
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def normalize_feed(body, source_key, actors, now=None, ransomware_names=()):
    now = now or datetime.now(timezone.utc)
    if b'<!DOCTYPE' in body.upper() or b'<!ENTITY' in body.upper():
        raise ValueError('Feed declarations are not supported')
    root = ET.fromstring(body)
    local = lambda tag: tag.rsplit('}', 1)[-1]
    if local(root.tag) not in {'rss', 'feed', 'RDF'}:
        raise ValueError('Expected RSS or Atom')
    matcher, aliases = actor_matcher(actors)
    gang_terms = {name.casefold(): name for name in ransomware_names if isinstance(name, str) and name.strip()}
    generic = {'play', 'space', 'money', 'meta', 'dark', 'team', 'lock', 'storm', 'group', 'data', 'world',
               'global', 'payload', 'unknown', 'evolution', 'shadow', 'telegram', 'bluesky', 'unsafe',
               'underground', 'silent', 'proton', 'quantum', 'syntax', 'leaked data', 'lockfile', 'redact'}
    gang_pattern = re.compile(r'(?<!\w)(?:' + '|'.join(re.escape(name) for name in sorted(gang_terms, key=len, reverse=True)) + r')(?!\w)', re.I) if gang_terms else None
    stories = []
    for item in [node for node in root.iter() if local(node.tag) in {'item', 'entry'}][:300]:
        fields = {}
        for node in item:
            tag = local(node.tag)
            if tag == 'link':
                if node.get('rel', 'alternate') == 'alternate':
                    fields.setdefault('link', node.get('href') or node.text or '')
            else:
                fields[tag] = ' '.join(node.itertext())
        title, url = clean(fields.get('title'), 350), fields.get('link', '').strip()
        if not title or not safe_url(url):
            continue
        try:
            published = feed_date(fields.get('pubDate') or fields.get('published') or fields.get('date') or fields.get('updated') or '')
        except (ValueError, TypeError, OverflowError):
            continue
        if not now - timedelta(days=365) <= published <= now + timedelta(minutes=5):
            continue
        content = clean(' '.join([title, fields.get('description', ''), fields.get('summary', ''), fields.get('encoded', ''), fields.get('content', '')]), 150000)
        actor_ids = sorted({identifier for match in matcher.finditer(content) for identifier in aliases[match[0].casefold()]}) if matcher else []
        gang_matches = set()
        if gang_pattern:
            for match in gang_pattern.finditer(content):
                term = match[0].casefold()
                context = content[max(0, match.start()-80):match.end()+80]
                # Catalogue names can be ordinary words or social-network footer links.
                # Require attached actor context for every catalogue-only news match.
                escaped = re.escape(term)
                if term in generic:
                    explicit_name = escaped + r'\s+(?:ransomware|extortion)\s+(?:group|gang|operation)\b|\b(?:group|gang|operation)\s+(?:named|called|known\s+as)\s+' + escaped + r'\b'
                else:
                    explicit_name = escaped + r'\s+(?:ransomware|extortion|gang|cybercrime|threat\s+(?:actor|group)|hacking\s+group)\b|\b(?:ransomware|extortion|cybercrime)\s+(?:(?:group|gang|operation)\s+)?(?:known\s+as\s+)?' + escaped + r'\b'
                if not re.search(explicit_name, context, re.I):
                    continue
                gang_matches.add(gang_terms[term])
        if not actor_ids and not gang_matches and not THREAT_RE.search(content):
            continue
        facets = {key: [label for label, pattern in values if pattern.search(content)] for key, values in PATTERNS.items()}
        # This labels language in the report, never establishes a CVE->actor relationship.
        positive = re.search(r'\b(?:actively exploit(?:ed|ing)|exploitation in the wild|exploited in the wild|observed exploitation|ongoing exploitation)\b', content, re.I)
        negative = re.search(r'\b(?:no evidence|no signs|no reports|no indication|not known|not yet|not observed|not been|never|without evidence)\b.{0,100}\bexploit|\b(?:no|not)\s+(?:known\s+|active\s+|observed\s+)?(?:actively\s+)?exploit', content, re.I)
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode([(k,v) for k,v in query if not k.lower().startswith('utm_')]), ''))
        stories.append({'id': hashlib.sha256(url.encode()).hexdigest()[:20], 'title': title, 'url': url,
                        'sourceKey': source_key, 'source': FEEDS[source_key][0], 'kind': FEEDS[source_key][1],
                        'published': published.astimezone(timezone.utc).isoformat(), 'actorIds': actor_ids,
                        'otherNames': sorted({name.upper() for name in UNKNOWN_NAMES_RE.findall(content)})[:20],
                        'ransomwareNames': sorted(gang_matches, key=str.casefold),
                        'ransomwareIds': sorted({group_id(name) for name in gang_matches}),
                        'cves': cve_mentions(content)[:50],
                        'techniques': sorted(set(TECHNIQUE_RE.findall(content)))[:100],
                        'exploitationLanguage': bool(positive and not negative), **facets})
        stories[-1]['attemptLanguage'] = bool(ATTEMPT_WORDING_RE.search(content))
    return stories


def fetch_public(url, *, large=False):
    # Only fixed dataset and feed URLs call this function; article URLs are never fetched.
    request = urllib.request.Request(url, headers={'User-Agent': 'SECOPS-Portal/1.0 (public threat intelligence)',
                                                   'Accept': 'application/json, application/rss+xml, application/atom+xml, application/xml'})
    limit = 96 * 1024 * 1024 if large else 12 * 1024 * 1024
    with urllib.request.urlopen(request, timeout=60 if large else 20) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError('Public source exceeds size limit')
    return body


class ThreatIntel:
    def __init__(self, owner):
        self.owner = owner
        self.ransomware = RansomwareIntel(owner, lambda url: fetch_public(url))
        self.daily = DailyBriefings(owner.cache_root)

    def load_actors(self):
        return normalize_attack(json.loads(fetch_public(ATTACK_URL, large=True))), ATTACK_URL, []

    def load_news(self):
        previous = self.owner.cached(NEWS_KEY).get('data', {})
        actor_record = self.owner.cached(ACTOR_KEY)
        actors = actor_record.get('data', {}).get('actors', {})
        ransomware = self.owner.cached(RANSOM_KEY).get('data', {})
        gang_names = sorted({name for key in GROUP_CATALOGUES for name in ransomware.get('providers', {}).get(key, [])})
        now = datetime.now(timezone.utc)
        stories = {story['url']: dict(story) for story in previous.get('stories', [])}
        if previous.get('ransomwareMatcherVersion') != RANSOMWARE_MATCHER_VERSION:
            for story in stories.values():
                story['ransomwareNames'], story['ransomwareIds'] = [], []
        feeds, warnings, successes = {}, [], 0
        def collect(item):
            key, (_, _, url) = item
            try:
                rows = normalize_feed(fetch_public(url), key, actors, now, gang_names)
                return key, rows, {'fetchedAt': now.isoformat(), 'count': len(rows)}
            except Exception:
                return key, [], {**previous.get('feeds', {}).get(key, {}), 'error': 'Source unavailable; saved reports are retained.'}
        results, slots = queue.Queue(), threading.Semaphore(4)
        def worker(item):
            with slots:
                results.put(collect(item))
        for item in FEEDS.items():
            threading.Thread(target=worker, args=(item,), daemon=True, name='threat-feed-' + item[0]).start()
        for _ in FEEDS:
            key, rows, feed = results.get()
            feeds[key] = feed
            if feed.get('error'):
                warnings.append(FEEDS[key][0] + ' is unavailable; earlier reports are retained.')
            else:
                successes += 1
            for row in rows:
                stories[row['url']] = row
        if not successes:
            raise ValueError('All public threat feeds are unavailable')
        retained = [story for story in stories.values() if now - timedelta(days=365) <= parse_time(story['published']) <= now + timedelta(minutes=5)]
        retained.sort(key=lambda row: (row['published'], row['id']), reverse=True)
        return {'schema': 1, 'stories': retained[:1200], 'feeds': feeds, 'actorVersion': actor_record.get('fetchedAt'), 'ransomwareVersion': ransomware.get('catalogueToken'), 'ransomwareMatcherVersion': RANSOMWARE_MATCHER_VERSION, 'attemptSchema': 1}, 'Public threat reporting feeds', warnings

    def tick(self, force=False):
        actors = self.owner.schedule(ACTOR_KEY, self.load_actors, 86400, force)
        ransomware_record = self.ransomware.tick(force)
        previous_news = self.owner.cached(NEWS_KEY).get('data', {})
        new_registry = bool(actors.get('fetchedAt') and actors.get('fetchedAt') != previous_news.get('actorVersion'))
        new_registry = new_registry or bool(ransomware_record.get('data', {}).get('catalogueToken') and ransomware_record['data']['catalogueToken'] != previous_news.get('ransomwareVersion'))
        new_registry = new_registry or previous_news.get('attemptSchema') != 1
        new_registry = new_registry or previous_news.get('ransomwareMatcherVersion') != RANSOMWARE_MATCHER_VERSION
        news = self.owner.schedule(NEWS_KEY, self.load_news, 900, force or new_registry)
        if news.get('data') and news['data'].get('ransomwareMatcherVersion') != RANSOMWARE_MATCHER_VERSION:
            # Do not display unvalidated legacy catalogue matches while a refresh is pending or failing.
            news = {**news, 'ransomwareMatching': True, 'data': {**news['data'], 'stories': [
                {**row, 'ransomwareNames': [], 'ransomwareIds': []} for row in news['data'].get('stories', [])]}}
        self.daily.update(actors, news, ransomware_record, self.owner.cached('kev'))
        return actors, news

    def snapshot(self, actor=None, force=False):
        if actor is not None and not GROUP_RE.fullmatch(actor):
            raise ValueError('Choose an ATT&CK group ID such as G0007.')
        actors_record, news_record = self.tick(force)
        actors = actors_record.get('data', {}).get('actors', {})
        if actor is not None and actors and actor not in actors:
            raise ValueError('This group is not in the current ATT&CK collection.')
        profile = dict(actors[actor]) if actor in actors else None
        if profile is not None:
            # Re-normalize older persisted procedure notes without requiring a full dataset download.
            profile['cves'] = cve_mentions(' '.join(row['procedure'] for row in profile['techniques']))
        kev_record = self.owner.cached('kev')
        kev = {row['cveID']: {'product': row.get('product'), 'vendor': row.get('vendorProject'), 'dateAdded': row.get('dateAdded')}
               for row in kev_record.get('data', {}).get('entries', [])}
        kev_fresh = bool(kev_record.get('fetchedAt') and (datetime.now(timezone.utc) - parse_time(kev_record['fetchedAt'])).total_seconds() < 3600 and not kev_record.get('error'))
        def state(record, ttl):
            if record.get('data'):
                return 'cached' if record.get('stale') or record.get('error') else 'ready'
            return 'loading' if record.get('updating') else 'unavailable'
        sources = []
        for key, (name, kind, url) in FEEDS.items():
            record = news_record.get('data', {}).get('feeds', {}).get(key, {})
            sources.append({'key': key, 'name': name, 'kind': kind, 'url': url, 'fetchedAt': record.get('fetchedAt'),
                            'state': 'cached' if (record.get('error') or news_record.get('error') or news_record.get('stale')) and record.get('fetchedAt') else 'unavailable' if record.get('error') else 'ready' if record.get('fetchedAt') else 'loading' if news_record.get('updating') else 'unavailable'})
        relevant_cves = {value for row in news_record.get('data', {}).get('stories', []) for value in row.get('cves', [])}
        if profile:
            relevant_cves.update(profile['cves'])
        result = {'checkedAt': datetime.now(timezone.utc).isoformat(), 'updating': actors_record.get('updating', False) or news_record.get('updating', False),
                  'matching': bool(actors_record.get('fetchedAt') and actors_record.get('fetchedAt') != news_record.get('data', {}).get('actorVersion')),
                  'registry': {'state': state(actors_record, 86400), 'fetchedAt': actors_record.get('fetchedAt'),
                               'version': actors_record.get('data', {}).get('version'), 'url': ATTACK_HOME},
                  'reporting': {'state': state(news_record, 900), 'fetchedAt': news_record.get('fetchedAt'), 'retentionDays': 365},
                  'sources': sources, 'warnings': [*actors_record.get('warnings', []), *news_record.get('warnings', [])],
                  'kev': {'fetchedAt': kev_record.get('fetchedAt'), 'state': ('available' if kev_fresh else 'cached') if kev else 'unavailable', 'url': KEV_URL},
                  'kevEntries': {key: value for key, value in kev.items() if key in relevant_cves}}
        ransomware = self.owner.cached(RANSOM_KEY).get('data', {})
        group_names = {}
        for key in GROUP_CATALOGUES:
            for name in ransomware.get('providers', {}).get(key, []):
                group_names.setdefault(group_id(name), name)
        result['ransomwareIndex'] = [{'id': identifier, 'name': name} for identifier, name in sorted(group_names.items(), key=lambda item: item[1].casefold())]
        result['matching'] = result['matching'] or news_record.get('ransomwareMatching', False) or bool(ransomware.get('catalogueToken') and ransomware['catalogueToken'] != news_record.get('data', {}).get('ransomwareVersion'))
        explicit_techniques = {value for row in news_record.get('data', {}).get('stories', []) for value in row.get('techniques', [])}
        result['techniqueIndex'] = {key: value for key, value in actors_record.get('data', {}).get('techniques', {}).items() if key in explicit_techniques}
        if actors_record.get('error'):
            result['warnings'].append('ATT&CK refresh failed; any saved group profiles remain available.')
        if news_record.get('error'):
            result['warnings'].append('Threat feed refresh failed; any saved reports remain available.')
        if actor is not None:
            result['actor'] = profile
            result['stories'] = [row for row in news_record.get('data', {}).get('stories', []) if actor in row.get('actorIds', [])]
        else:
            result['actors'] = [{'id': row['id'], 'name': row['name'], 'aliases': row['aliases'], 'description': row['description'][:500],
                                  'modified': row['modified'], 'url': row['url'], 'techniqueCount': len(row['techniques']),
                                  'softwareCount': len(row['software']), 'platforms': row['platforms']} for row in sorted(actors.values(), key=lambda row: row['name'].casefold())]
            result['stories'] = news_record.get('data', {}).get('stories', [])
        return result
