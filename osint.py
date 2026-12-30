"""On-demand public OSINT lookups and search links. No query or result disk storage."""
from __future__ import annotations

import concurrent.futures
import hashlib
import html
import ipaddress
import json
import re
import threading
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from shodan_intel import ShodanError

KINDS = {'person': 'Person name', 'username': 'Username', 'organisation': 'Organisation', 'domain': 'Domain', 'ip': 'Public IP address'}
ALL = list(KINDS)
PEOPLE = ['person', 'username', 'organisation']
SOURCES = [
    {'id': 'wikipedia', 'name': 'Wikipedia', 'mode': 'collect', 'types': ['person', 'organisation'], 'description': 'Public reference candidates; English-language index.', 'url': 'https://www.mediawiki.org/wiki/API:REST_API/Reference'},
    {'id': 'wikidata', 'name': 'Wikidata', 'mode': 'collect', 'types': ['person', 'organisation'], 'description': 'Entity labels, descriptions and reference links.', 'url': 'https://www.wikidata.org/wiki/Help:Data_access'},
    {'id': 'github', 'name': 'GitHub public API', 'mode': 'collect', 'types': PEOPLE, 'description': 'Public account candidates or an exact username. Rate limits apply.', 'url': 'https://docs.github.com/en/rest/search/search#search-users'},
    {'id': 'dns', 'name': 'Google Public DNS', 'mode': 'collect', 'types': ['domain'], 'description': 'Public A, AAAA and MX records; no connection to the target website.', 'url': 'https://developers.google.com/speed/public-dns/docs/doh/json'},
    {'id': 'ripe', 'name': 'RIPEstat', 'mode': 'collect', 'types': ['ip'], 'description': 'Announced network prefix and ASN; not a person or device location.', 'url': 'https://stat.ripe.net/docs/data-api/api-endpoints/network-info'},
    {'id': 'google', 'name': 'Google', 'mode': 'search', 'types': ALL, 'description': 'Open a prepared web search.'},
    {'id': 'bing', 'name': 'Bing', 'mode': 'search', 'types': ALL, 'description': 'Open a prepared web search.'},
    {'id': 'duckduckgo', 'name': 'DuckDuckGo', 'mode': 'search', 'types': ALL, 'description': 'Open a prepared web search.'},
    {'id': 'linkedin', 'name': 'LinkedIn', 'mode': 'search', 'types': ['person', 'organisation'], 'description': 'Search indexed professional pages through Google; platform access may require sign-in.'},
    {'id': 'github-web', 'name': 'GitHub search', 'mode': 'search', 'types': PEOPLE, 'description': 'Open GitHub account search.'},
    {'id': 'reddit', 'name': 'Reddit', 'mode': 'search', 'types': PEOPLE, 'description': 'Search indexed public Reddit pages through Google.'},
    {'id': 'x', 'name': 'X', 'mode': 'search', 'types': PEOPLE, 'description': 'Search indexed public X pages through Google; sign-in may be required.'},
    {'id': 'facebook', 'name': 'Facebook', 'mode': 'search', 'types': PEOPLE, 'description': 'Search indexed public Facebook pages through Google.'},
    {'id': 'instagram', 'name': 'Instagram', 'mode': 'search', 'types': PEOPLE, 'description': 'Search indexed public Instagram pages through Google.'},
    {'id': 'youtube', 'name': 'YouTube', 'mode': 'search', 'types': PEOPLE, 'description': 'Open a channel or video search.'},
    {'id': 'tiktok', 'name': 'TikTok', 'mode': 'search', 'types': PEOPLE, 'description': 'Search indexed public TikTok pages through Google.'},
    {'id': 'crt', 'name': 'crt.sh', 'mode': 'search', 'types': ['domain'], 'description': 'Open certificate transparency search.'},
    {'id': 'icann', 'name': 'ICANN Lookup', 'mode': 'search', 'types': ['domain'], 'description': 'Open public domain registration lookup; some fields are redacted.'},
    {'id': 'wayback', 'name': 'Wayback Machine', 'mode': 'search', 'types': ['domain'], 'description': 'Open available historical website captures.'},
    {'id': 'virustotal', 'name': 'VirusTotal', 'mode': 'search', 'types': ['domain', 'ip'], 'description': 'Open the existing indicator report; access limits may apply.'},
    {'id': 'shodan', 'name': 'Shodan', 'mode': 'search', 'types': ['domain', 'ip'], 'description': 'Open indexed infrastructure results; account access may be required.'},
    {'id': 'shodan-api', 'name': 'Shodan API', 'mode': 'collect', 'types': ['domain', 'ip', 'organisation'], 'description': 'Indexed hosts, ports, services, reported OS and CVE associations. Domain and organisation searches may use query credits. Select explicitly to query.', 'url': 'https://developer.shodan.io/api'},
]
BY_ID = {source['id']: source for source in SOURCES}
DEFAULTS = {
    'person': ['wikipedia', 'wikidata', 'google', 'duckduckgo', 'linkedin'],
    'username': ['github', 'google', 'github-web', 'reddit', 'x'],
    'organisation': ['wikipedia', 'wikidata', 'google', 'linkedin'],
    'domain': ['dns', 'google', 'crt', 'icann', 'wayback'],
    'ip': ['ripe', 'google', 'virustotal', 'shodan'],
}
API_HOSTS = {'en.wikipedia.org', 'www.wikidata.org', 'api.github.com', 'dns.google', 'stat.ripe.net'}
MAX_RESPONSE = 2 * 1024 * 1024


def catalog(shodan_configured=False):
    sources = [{**source, **({'configured': bool(shodan_configured)} if source['id'] == 'shodan-api' else {})} for source in SOURCES]
    return {'types': [{'id': key, 'name': value} for key, value in KINDS.items()], 'sources': sources, 'defaults': DEFAULTS}


def clean(value, limit=350):
    if not isinstance(value, str): return ''
    return ' '.join(re.sub(r'<[^>]*>', '', html.unescape(value)).split())[:limit]


def validate(payload):
    if not isinstance(payload, dict) or set(payload) != {'type', 'query', 'sources'}:
        raise ValueError('Provide a lookup type, query and selected sources.')
    kind, query, selected = payload['type'], payload['query'], payload['sources']
    if not isinstance(kind, str) or kind not in KINDS: raise ValueError('Choose a supported lookup type.')
    if not isinstance(query, str) or any(unicodedata.category(ch).startswith('C') for ch in query):
        raise ValueError('Enter a valid public identifier.')
    query = ' '.join(unicodedata.normalize('NFKC', query).strip().split())
    if not 1 <= len(query) <= 253: raise ValueError('Enter an identifier of up to 253 characters.')
    if kind in {'person', 'organisation'}:
        if len(query) < 2 or len(query) > 160 or not any(ch.isalpha() for ch in query) or any(not (ch.isalnum() or ch.isspace() or unicodedata.category(ch).startswith('M') or ch in ".'’&()-") for ch in query):
            raise ValueError('Use a name of 2–160 characters, without URLs or search operators.')
    elif kind == 'username':
        query = query.removeprefix('@')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}', query): raise ValueError('Use a username of up to 64 letters, numbers, dots, underscores or hyphens.')
    elif kind == 'domain':
        try: query = query.rstrip('.').encode('idna').decode('ascii').lower()
        except UnicodeError: raise ValueError('Enter a valid domain name.') from None
        labels = query.split('.')
        if len(query) > 253 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels) or labels[-1] in {'local', 'internal', 'localhost', 'test', 'invalid', 'example', 'onion', 'i2p'}:
            raise ValueError('Enter a public domain such as example.com, without a URL, port or path.')
        try: ipaddress.ip_address(query)
        except ValueError: pass
        else: raise ValueError('Choose Public IP address for an IP lookup.')
        if labels[-1].isdigit(): raise ValueError('Enter a public domain name.')
    elif kind == 'ip':
        try:
            address = ipaddress.ip_address(query)
            if '%' in query or not address.is_global or address.is_multicast: raise ValueError
            query = str(address)
        except ValueError: raise ValueError('Enter a public IPv4 or IPv6 address.') from None
    if not isinstance(selected, list) or not 1 <= len(selected) <= len(SOURCES) or any(not isinstance(key, str) or key not in BY_ID or kind not in BY_ID[key]['types'] for key in selected) or len(set(selected)) != len(selected):
        raise ValueError('Select compatible sources for this lookup type.')
    return kind, query, selected


def search_url(key, kind, query):
    encoded = urllib.parse.quote(query, safe='')
    term = f'"{query}"'
    google = lambda text: 'https://www.google.com/search?' + urllib.parse.urlencode({'q': text})
    if key == 'google': return google(term)
    if key == 'bing': return 'https://www.bing.com/search?' + urllib.parse.urlencode({'q': term})
    if key == 'duckduckgo': return 'https://duckduckgo.com/?' + urllib.parse.urlencode({'q': term})
    sites = {'linkedin': 'linkedin.com/in' if kind == 'person' else 'linkedin.com/company', 'reddit': 'reddit.com', 'x': 'x.com', 'facebook': 'facebook.com', 'instagram': 'instagram.com', 'tiktok': 'tiktok.com'}
    if key in sites: return google(f'site:{sites[key]} {term}')
    if key == 'github-web': return 'https://github.com/search?' + urllib.parse.urlencode({'q': term + (' type:org' if kind == 'organisation' else ''), 'type': 'users'})
    if key == 'youtube': return 'https://www.youtube.com/results?' + urllib.parse.urlencode({'search_query': query})
    if key == 'crt': return 'https://crt.sh/?' + urllib.parse.urlencode({'q': query})
    if key == 'icann': return f'https://lookup.icann.org/en/lookup?name={encoded}'
    if key == 'wayback': return f'https://web.archive.org/web/*/{encoded}/*'
    if key == 'virustotal': return f'https://www.virustotal.com/gui/{"domain" if kind == "domain" else "ip-address"}/{encoded}'
    if key == 'shodan': return 'https://www.shodan.io/search?' + urllib.parse.urlencode({'query': f'hostname:{query}' if kind == 'domain' else query})
    raise ValueError('Unknown search platform.')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise OSError('Provider redirected; open the source directly.')


def fetch_json(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in API_HOSTS or parsed.port not in (None, 443) or parsed.username or parsed.password:
        raise ValueError('Unsupported public API destination.')
    request = urllib.request.Request(url, headers={'User-Agent': 'SECOPS-OSINT/1.0 (public-source research)', 'Accept': 'application/json', 'Accept-Encoding': 'identity'})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=6) as response:
        body = response.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE: raise ValueError('Provider response exceeded the limit.')
    data = json.loads(body)
    if not isinstance(data, dict): raise ValueError('Unexpected provider response.')
    return data


def result(source, title, description, url, **extra):
    return {'id': hashlib.sha256((source+'\0'+url).encode()).hexdigest()[:20], 'sourceId': source, 'source': BY_ID[source]['name'], 'title': clean(title, 160), 'description': clean(description), 'url': url, 'assessment': 'Candidate / source observation', **extra}


class SourceUnsupported(Exception): pass


def collect(key, kind, query):
    params = urllib.parse.urlencode
    if key == 'wikipedia':
        data = fetch_json('https://en.wikipedia.org/w/rest.php/v1/search/page?' + params({'q': query, 'limit': 6}))
        if not isinstance(data.get('pages'), list): raise ValueError('Unexpected Wikipedia response.')
        return [result(key, row.get('title', ''), row.get('description') or 'Public encyclopedia reference.', 'https://en.wikipedia.org/wiki/'+urllib.parse.quote(row['key'], safe='')) for row in data['pages'][:6] if isinstance(row, dict) and isinstance(row.get('key'), str)]
    if key == 'wikidata':
        data = fetch_json('https://www.wikidata.org/w/api.php?' + params({'action': 'wbsearchentities', 'search': query, 'language': 'en', 'format': 'json', 'limit': 6}))
        if not isinstance(data.get('search'), list): raise ValueError('Unexpected Wikidata response.')
        return [result(key, row.get('label', row['id']), row.get('description') or 'Public entity reference.', 'https://www.wikidata.org/wiki/'+row['id']) for row in data['search'][:6] if isinstance(row, dict) and re.fullmatch(r'Q[1-9][0-9]*', str(row.get('id', '')))]
    if key == 'github':
        if kind == 'username':
            if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?', query):
                raise SourceUnsupported('GitHub usernames use letters, numbers and hyphens, up to 39 characters.')
            data = fetch_json('https://api.github.com/users/'+urllib.parse.quote(query, safe=''))
            if not isinstance(data.get('login'), str): raise ValueError('Unexpected GitHub profile response.')
            items = [data]
        else:
            q = f'"{query}" in:fullname type:{"org" if kind == "organisation" else "user"}'
            data = fetch_json('https://api.github.com/search/users?' + params({'q': q, 'per_page': 6}))
            if not isinstance(data.get('items'), list): raise ValueError('Unexpected GitHub response.')
            items = data['items'][:6]
        rows = []
        for row in items:
            login = row.get('login') if isinstance(row, dict) else None
            if not isinstance(login, str) or not re.fullmatch(r'[A-Za-z0-9-]{1,39}', login): continue
            label = (clean(row.get('name'), 100)+' · ' if kind == 'username' and row.get('name') else '')+login
            rows.append(result(key, label, 'Public GitHub account. A matching name or username does not establish identity across platforms.', 'https://github.com/'+login))
        return rows
    if key == 'dns':
        def lookup(record_type):
            data = fetch_json('https://dns.google/resolve?' + params({'name': query, 'type': record_type, 'edns_client_subnet': '0.0.0.0/0'}))
            if data.get('Status') not in (0, 3): raise ValueError('DNS lookup was not successful.')
            return [result(key, f'{query} · {record_type}', clean(row.get('data'), 350), 'https://dns.google/resolve?' + params({'name': query, 'type': record_type}), recordType=record_type) for row in data.get('Answer', [])[:8] if isinstance(row, dict) and row.get('type') == {'A': 1, 'AAAA': 28, 'MX': 15}[record_type]]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            return [row for rows in pool.map(lookup, ['A', 'AAAA', 'MX']) for row in rows]
    if key == 'ripe':
        payload = fetch_json('https://stat.ripe.net/data/network-info/data.json?' + params({'resource': query}))
        data = payload.get('data', {})
        if payload.get('status') != 'ok' or not isinstance(data, dict): raise ValueError('Unexpected RIPEstat response.')
        prefix = data.get('prefix')
        if not isinstance(prefix, str) or not prefix: return []
        network = ipaddress.ip_network(prefix)
        if ipaddress.ip_address(query) not in network: raise ValueError('Unexpected network prefix.')
        asns = [str(value) for value in data.get('asns', [])[:8] if str(value).isdigit()]
        return [result(key, f'{query} · {prefix}', 'Announcing ASN: '+(', '.join('AS'+value for value in asns) or 'Not supplied')+'. Network routing context; no device or person attribution.', 'https://stat.ripe.net/resource/'+urllib.parse.quote(query, safe=''))]
    raise ValueError('Unknown collection source.')


class LookupBusy(Exception): pass


class OSINTLookup:
    def __init__(self, shodan=None):
        self.slots = threading.BoundedSemaphore(3)
        self.shodan = shodan

    def lookup(self, payload):
        kind, query, selected = validate(payload)
        if not self.slots.acquire(blocking=False): raise LookupBusy('Other lookups are running. Try again shortly.')
        try:
            checked = datetime.now(timezone.utc).isoformat(timespec='seconds')
            automatic = [key for key in selected if BY_ID[key]['mode'] == 'collect']
            def one(key):
                source = {'id': key, 'name': BY_ID[key]['name'], 'checkedAt': checked}
                try:
                    if key == 'shodan-api':
                        if self.shodan is None:
                            raise ShodanError('unconfigured', 'Configure the Shodan API key in Administrator maintenance.')
                        data = self.shodan.lookup(kind, query)
                        rows = [result(key, item['ip'], ' · '.join(filter(None, [item['organisation'], item['asn'], 'Reported OS: ' + (item['os'] or 'Not supplied'), 'Indexed ports: ' + (', '.join(map(str, item['ports'])) or 'Not supplied')])) + '. CVE associations require verification against the installed product and version.', 'https://www.shodan.io/host/' + item['ip'], host=item, retrievedAt=data['retrievedAt']) for item in data['hosts']]
                        return {**source, 'state': 'ready' if rows else 'empty', 'count': len(rows), 'message': data['message'], 'cached': data['cached'], 'retrievedAt': data['retrievedAt'], 'serviceMatches': data['serviceMatches']}, [{**row, 'collectedAt': data['retrievedAt']} for row in rows]
                    rows = collect(key, kind, query)
                    return {**source, 'state': 'ready' if rows else 'empty', 'count': len(rows), 'message': 'Public results collected.' if rows else 'No results returned by this source.'}, [{**row, 'collectedAt': checked} for row in rows]
                except SourceUnsupported as error:
                    return {**source, 'state': 'unsupported', 'count': None, 'message': str(error)}, []
                except ShodanError as error:
                    return {**source, 'state': error.state, 'count': None, 'message': str(error)}, []
                except urllib.error.HTTPError as error:
                    error.close()
                    if key == 'github' and kind == 'username' and error.code == 404:
                        return {**source, 'state': 'empty', 'count': 0, 'message': 'No public GitHub account returned for this username.'}, []
                    return {**source, 'state': 'rate-limited' if error.code in (403, 429) else 'unavailable', 'count': None, 'message': 'Source access limited. Try later or use the source search links.'}, []
                except Exception:
                    return {**source, 'state': 'unavailable', 'count': None, 'message': 'Source could not be checked; this does not establish an absence of results.'}, []
            statuses, rows = [], []
            if automatic:
                with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                    for status, items in pool.map(one, automatic): statuses.append(status); rows.extend(items)
            searches = [{'id': key, 'name': BY_ID[key]['name'], 'description': BY_ID[key]['description'], 'url': search_url(key, kind, query)} for key in selected if BY_ID[key]['mode'] == 'search']
            return {'type': kind, 'query': query, 'checkedAt': checked, 'results': rows, 'sources': statuses, 'searches': searches,
                    'partial': any(row['state'] in {'unavailable', 'rate-limited', 'unsupported', 'unconfigured', 'access-limited'} for row in statuses),
                    'notice': 'Name and username matches are candidates for source review. Search links open the selected service; they are not scraped results.'}
        finally:
            self.slots.release()
