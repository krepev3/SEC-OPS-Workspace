"""Bounded local email triage. Rules produce review leads, never a safe/malicious verdict."""
from __future__ import annotations

import difflib
import html
import re
import unicodedata
from datetime import datetime, timezone
from email import policy
from email.parser import Parser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlsplit

MAX_EMAIL = 512 * 1024
MAX_BODY = 65536


def clean(value, limit=300):
    return ' '.join(''.join(ch for ch in str(value) if not unicodedata.category(ch).startswith('C')).split())[:limit]


def domain(value):
    if not isinstance(value, str):
        raise ValueError('Enter a domain without a URL, port or path.')
    try:
        result = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ValueError('Enter a valid domain.') from None
    labels = result.split('.')
    if len(result) > 253 or len(labels) < 2 or labels[-1].isdigit() or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise ValueError('Enter a domain without a URL, port or path.')
    return result


def belongs(actual, expected):
    return actual == expected or actual.endswith('.' + expected)


def defang(value):
    return clean(value, 2048).replace('https://', 'hxxps://').replace('http://', 'hxxp://').replace('.', '[.]').replace('@', '[@]')


class BodyHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links, self.anchors, self.unlinked = [], [], [], []
        self.hidden, self.used = 0, 0

    def handle_starttag(self, tag, attrs):
        if tag in {'script', 'style'}:
            self.hidden += 1
        if tag == 'a' and len(self.links) < 40:
            values = dict(attrs)
            self.anchors.append([values.get('href', '')[:2048], []])

    def handle_endtag(self, tag):
        if tag in {'script', 'style'}:
            self.hidden = max(0, self.hidden - 1)
        if tag == 'a' and self.anchors:
            href, label = self.anchors.pop()
            self.links.append((href, ''.join(label)))

    def handle_data(self, data):
        if self.hidden or self.used >= MAX_BODY:
            return
        value = data[:MAX_BODY-self.used]
        self.used += len(value)
        self.text.append(value)
        if self.anchors:
            self.anchors[-1][1].append(value)
        else:
            self.unlinked.append(value)


def strip_auth_comments(value):
    """Only recognize method results outside comments/quoted reason strings."""
    output, depth, quoted, escape = [], 0, False, False
    for char in value[:8192]:
        if escape:
            escape = False
            continue
        if char == '\\':
            escape = True
            continue
        if char == '"' and depth == 0:
            quoted = not quoted
            output.append(' ')
        elif not quoted:
            if char == '(':
                depth += 1
            elif char == ')' and depth:
                depth -= 1
                output.append(' ')
            elif depth == 0:
                output.append(char)
    return ''.join(output)


def authentication(message, gateway):
    rows = []
    for value in message.get_all('Authentication-Results', [])[:12]:
        parts = strip_auth_comments(str(value)).split(';')
        authserv = clean(parts[0], 253).split(' ')[0].lower().rstrip('.')
        methods = {'spf': [], 'dkim': [], 'dmarc': []}
        for part in parts[1:]:
            match = re.match(r'^\s*(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|policy)\b', part, re.I)
            if match:
                methods[match[1].lower()].append(match[2].lower())
        rows.append({'authservId': authserv, 'selectedGateway': bool(gateway and gateway == authserv), 'methods': methods})
    return rows


def analyze(payload):
    if not isinstance(payload, dict) or set(payload) != {'rawEmail', 'expectedDomain', 'gateway'}:
        raise ValueError('Provide email content and the optional expected domain and receiving gateway.')
    if not isinstance(payload['expectedDomain'], str) or not isinstance(payload['gateway'], str):
        raise ValueError('Optional domain and gateway fields must be text.')
    raw = payload['rawEmail']
    if not isinstance(raw, str) or not raw.strip() or '\x00' in raw or len(raw.encode('utf-8')) > MAX_EMAIL:
        raise ValueError('Paste an email or load an .eml file up to 512 KiB, without null bytes.')
    expected = domain(payload['expectedDomain']) if payload['expectedDomain'] else ''
    gateway = domain(payload['gateway']) if payload['gateway'] else ''
    normalized = raw.replace('\r\n', '\n').replace('\r', '\n')
    header_block = normalized.split('\n\n', 1)[0]
    if len(header_block.encode('utf-8')) > 65536:
        raise ValueError('The header block exceeds the 64 KiB analysis limit.')
    try:
        message = Parser(policy=policy.default).parsestr(normalized)
    except (ValueError, RecursionError):
        raise ValueError('Email structure could not be parsed within the analysis limits.') from None
    findings, gaps = [], []
    def finding(code, level, title, evidence, detail):
        findings.append({'id': code, 'level': level, 'title': title, 'evidence': clean(evidence, 500), 'detail': detail})
    identities = {}
    for field in ['From', 'Reply-To', 'Return-Path', 'To']:
        values = message.get_all(field, [])
        parsed = []
        try:
            pairs = getaddresses([str(value) for value in values])
        except (ValueError, TypeError):
            pairs = []
        for name, email in pairs[:20]:
            if '@' not in email:
                continue
            try:
                host = domain(email.rsplit('@', 1)[1])
            except ValueError:
                continue
            parsed.append({'name': clean(name, 160), 'email': clean(email, 254), 'domain': host})
        identities[field] = parsed
        if field in {'From', 'Reply-To', 'Return-Path'} and len(values) > 1:
            finding('duplicate-'+field.lower(), 'review', 'Repeated '+field+' headers', f'{len(values)} header fields', 'Ambiguous sender routing needs review; parsers and mail clients may interpret repeated fields differently.')
    senders, replies, returns = identities['From'], identities['Reply-To'], identities['Return-Path']
    sender = senders[0] if len(senders) == 1 else None
    if not sender:
        gaps.append('A single valid From address was not available; sender-domain checks are incomplete.')
    if sender and replies and any(row['domain'] != sender['domain'] for row in replies):
        finding('reply-domain', 'review', 'Replies route to a different domain', f"From: {sender['domain']}; Reply-To: {', '.join(row['domain'] for row in replies)}", 'Confirm the reply destination through an established contact. Legitimate support and mailing services can also use separate domains.')
    if sender and returns and any(row['domain'] != sender['domain'] for row in returns):
        finding('return-domain', 'context', 'Envelope sender uses a different domain', ', '.join(row['domain'] for row in returns), 'Common with delegated email providers; this difference alone does not establish spoofing.')
    if sender and expected:
        if not belongs(sender['domain'], expected):
            try:
                decoded = sender['domain'].encode('ascii').decode('idna')
            except UnicodeError:
                decoded = sender['domain']
            similarity = difflib.SequenceMatcher(None, sender['domain'], expected).ratio()
            level = 'review' if similarity >= .75 or 'xn--' in sender['domain'] else 'context'
            finding('expected-domain', level, 'Sender differs from the expected domain', f"Observed: {sender['domain']}; expected: {expected}" + (f'; Unicode form: {decoded}' if decoded != sender['domain'] else ''), 'Domain resemblance is a heuristic. Confirm the exact vendor or organisation domain; this check does not establish ownership or use a public-suffix database.')
    elif not expected:
        gaps.append('No expected organisation/vendor domain supplied; targeted lookalike comparison was not run.')
    if sender:
        for shown in re.findall(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', sender['name']):
            if shown.lower() != sender['email'].lower():
                finding('display-address', 'review', 'Display name contains a different email address', f"Displayed: {shown}; actual: {sender['email']}", 'Mail clients may emphasize the display name. Review the actual sender address.')
                break
        if 'xn--' in sender['domain']:
            finding('international-domain', 'context', 'Internationalized sender domain', sender['domain'], 'Internationalized domains can be legitimate. Compare the decoded form with the expected domain.')
    bodies, url_texts, links, attachments, parts_seen, body_cut = [], [], [], [], 0, False
    pending = [message]
    while pending:
        part = pending.pop(0)
        parts_seen += 1
        if parts_seen > 100:
            body_cut = True
            break
        if part.get_content_disposition() == 'attachment' or part.get_filename():
            attachments.append({'name': clean(part.get_filename() or 'Unnamed part', 160), 'type': clean(part.get_content_type(), 80)})
            continue
        if part.get_content_maintype() == 'multipart':
            pending.extend(list(part.iter_parts())[:101])
            continue
        if part.get_content_type() not in {'text/plain', 'text/html'}:
            attachments.append({'name': 'Unnamed part', 'type': clean(part.get_content_type(), 80)})
            continue
        try:
            data = part.get_payload(decode=True)
            if not isinstance(data, bytes):
                continue
            if len(data) > MAX_BODY:
                body_cut = True
            try:
                content = data[:MAX_BODY].decode(part.get_content_charset() or 'utf-8', errors='replace')
            except LookupError:
                content = data[:MAX_BODY].decode('utf-8', errors='replace')
            if part.get_content_type() == 'text/html':
                parser = BodyHTML(); parser.feed(content); content = ' '.join(parser.text); links.extend(parser.links); links.extend((href, ''.join(label)) for href, label in parser.anchors); url_texts.append(' '.join(parser.unlinked))
            else:
                url_texts.append(content)
            if content.strip():
                bodies.append(content)
            if sum(map(len, bodies)) > MAX_BODY:
                body_cut = True
                break
        except (ValueError, TypeError):
            gaps.append('A text part could not be decoded.')
    subject = clean(message.get('Subject', ''), 240)
    content = html.unescape(subject + '\n' + '\n'.join(bodies)[:MAX_BODY])
    patterns = [
        ('bank-change', 'high', 'Payment-detail change language', r'\b(?:new|updated?|changed?|different)\s+(?:bank(?:ing)?\s+)?(?:account|details|instructions)|\b(?:change|update)\b[^\n.!?]{0,40}\b(?:bank(?:ing)?|wire|payment|direct deposit)\b', 'Verify payment changes through a known contact and your normal approval process.'),
        ('payment', 'review', 'Payment or value-transfer request', r'\b(?:wire transfer|bank transfer|remit|gift cards?|pay(?:ment)?\s+(?:the\s+)?invoice|send\s+(?:the\s+)?(?:funds|money)|transfer\s+(?:the\s+)?(?:funds|money))\b', 'The wording can occur in legitimate invoices. Review the destination and business context.'),
        ('urgency', 'context', 'Urgency or deadline language', r'\b(?:urgent|immediately|asap|within\s+\d+\s+hours?|before close of business|right away)\b', 'Urgency can pressure a reviewer; the words alone are not evidence of fraud.'),
        ('secrecy', 'review', 'Secrecy or approval-bypass language', r'\b(?:confidential|keep (?:it|this) (?:secret|between us)|do not (?:call|tell|inform)|don.t (?:call|tell)|bypass (?:the )?approval)\b', 'Confirm requests that discourage independent verification or normal approvals.'),
        ('credentials', 'high', 'Credential or sign-in request language', r'\b(?:verify|confirm|enter|share|send|reset)\s+(?:your\s+)?(?:password|credentials|login|sign.in|mfa code|verification code)\b', 'Review the original request with your security team; this is a content signal, not a validated credential-theft finding.'),
    ]
    for code, level, title, pattern, detail in patterns:
        match = re.search(pattern, content, re.I)
        if match:
            finding(code, level, title, match.group(), detail)
    links.extend((match.group(), '') for match in re.finditer(r'https?://[^\s<>"\[\]]{1,2048}', subject + '\n' + '\n'.join(url_texts)[:MAX_BODY], re.I))
    indicators, seen = [], set()
    for target, label in links[:80]:
        target = html.unescape(target).strip().rstrip(').,;')
        if target in seen:
            continue
        seen.add(target)
        try:
            parsed = urlsplit(target)
            if parsed.scheme.lower() not in {'http', 'https'} or not parsed.hostname:
                continue
            actual = parsed.hostname.encode('idna').decode('ascii').lower()
            labels = re.search(r'(?:https?://)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?:[/\s]|$)', label)
            if labels and labels.group(1).lower() != actual:
                finding('link-label-'+str(len(indicators)), 'review', 'Visible link domain differs from its destination', f"Label: {labels.group(1)}; destination: {actual}", 'A link-label difference needs review. Tracking and redirect services may also cause a difference.')
            if parsed.username or parsed.password:
                finding('link-userinfo-'+str(len(indicators)), 'review', 'Link contains an embedded user-information segment', 'Destination host: ' + defang(actual) + '; user-information value omitted.', 'The text before @ in a URL is not the destination hostname.')
            # Exclude path/query fragments, which may contain tokens or personal identifiers.
            indicators.append({'host': defang(actual), 'scheme': parsed.scheme.lower(), 'display': defang(parsed.scheme.lower()+'://'+actual), 'note': 'Path and query omitted; destination not visited.'})
        except (ValueError, UnicodeError):
            continue
        if len(indicators) >= 30:
            break
    auth = authentication(message, gateway)
    if not auth:
        gaps.append('No Authentication-Results header found. SPF, DKIM and DMARC were not evaluated.')
    if gateway and not any(row['selectedGateway'] for row in auth):
        gaps.append('The selected receiving gateway was not found in Authentication-Results.')
    gaps.append('Reported SPF/DKIM/DMARC values are copied header claims. Header provenance and cryptographic signatures are not independently validated; passing authentication does not exclude BEC.')
    if not bodies:
        gaps.append('No supported text body found. Content-language checks are incomplete.')
    if body_cut:
        gaps.append('Content was truncated at the analysis limits (64 KiB of text, 100 MIME parts); findings are partial.')
    if message.defects:
        gaps.append('The email parser reported malformed message structure; interpretation may be incomplete.')
    gaps.append('Content rules use a limited set of English phrases; other languages and subtle social engineering may be missed.')
    gaps.append('Attachments are listed by name/type only; their contents are not scanned. No mailbox sign-in logs or conversation history were checked.')
    levels = {row['level'] for row in findings}
    priority = 'high' if 'high' in levels else 'review' if 'review' in levels else 'limited'
    return {'checkedAt': datetime.now(timezone.utc).isoformat(timespec='seconds'), 'priority': priority, 'summary': {'high': 'High-priority review signals', 'review': 'Review signals identified', 'limited': 'Limited signals in supplied content'}[priority], 'notice': 'This is rule-based triage, not a verdict that the email is malicious or safe. Breach exposure is checked separately and does not change this assessment.', 'subject': subject or 'No subject supplied', 'identities': identities, 'expectedDomain': expected or None, 'gateway': gateway or None, 'authentication': auth, 'findings': findings, 'indicators': indicators, 'attachments': attachments[:30], 'gaps': gaps, 'references': [{'title': 'FBI / IC3 · Business Email Compromise', 'url': 'https://www.ic3.gov/CrimeInfo/BEC'}]}
