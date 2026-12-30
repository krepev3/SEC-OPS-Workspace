"""Portal route boundaries and local-only post-login destinations."""
from urllib.parse import urlsplit

PAGES = {'/', '/index.html', '/tools.html', '/workspaces.html', '/vulnerability-intelligence.html',
         '/monthly-intelligence.html', '/threat-intelligence.html', '/osint.html',
         '/bec-analysis.html', '/honeypot.html', '/maintenance.html'}
PUBLIC_ASSETS = {'/login.js', '/login.css', '/styles.css'}
PUBLIC_READ = PUBLIC_ASSETS | {'/login.html', '/api/admin/session', '/api/auth/check'}


def safe_destination(value):
    if (not isinstance(value, str) or len(value) > 2048 or not value.startswith('/')
            or value.startswith('//') or '\\' in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        return '/'
    try:
        parsed = urlsplit(value)
    except ValueError:
        return '/'
    if parsed.scheme or parsed.netloc or parsed.path not in PAGES:
        return '/'
    return value
