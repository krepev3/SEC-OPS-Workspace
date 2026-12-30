# SEC//OPS portal login

Open the usual portal address. `/login.html` is the entry page when signed out.
Use the existing SEC//OPS administrator password. No password is created,
revealed or reset by installing this feature. This is the existing single
administrator account; there is no separate viewer role or multiuser account
database. Password changes remain available in Administrator maintenance.

The Python portal requires a valid server session for all workspace documents,
data/status APIs, saved tool URLs, runtime configuration and project ZIPs.
Public access is limited to login, its CSS/JavaScript/theme CSS, and minimal
authentication status. Browser documents redirect to login; data APIs return
401. Both GET and HEAD use authorization and the static allowlist. POST actions
require authentication plus existing origin/action checks. The Meercata ingestion
POST retains its independent HTTPS sensor bearer authentication and deduplication.
It does not use browser sessions. Sensor settings, queues and API keys are unchanged.

Sessions expire after 30 minutes, are revoked on logout/password reset, and end
on service restart. The existing host-only Secure/HttpOnly/SameSite=Strict cookie
is used under HTTPS. Loopback HTTP uses the existing development cookie. Login
retains password hashing and the five-failure/five-minute limit. The backend must
remain bound to loopback behind HTTPS. No credentials are stored in browser
storage or passed in URLs. Return destinations are limited to known local pages.

Sign out in the header revokes the token and notifies other open SEC//OPS tabs.
Visible tabs check their session every 30 seconds; API 401s redirect immediately.
Restored/returning tabs verify the session before revealing content. All portal
responses use no-store. An already displayed page in an idle tab may remain
visible until its next check; requests are always checked on the server.

## Direct terminal and remote desktop routes

These routes are served by Nginx rather than Python, so the app gate alone does
not protect their direct URLs. `secops-nginx-auth.conf` adds `auth_request` to
`/terminal/blue/`, `/terminal/red/` and `/guacamole/`, using the bodyless
`/api/auth/check` endpoint. The check fails closed if the portal is unavailable;
sign-in redirects occur on 401. Guacamole keeps its own application authentication.
Existing WebSocket connections are checked at connection establishment, not on
each frame. SEC//OPS sign-out unloads its embedded workspaces; independently open
connections may continue until closed. Other external tools keep their own logins.

The proxy guard is a **separate host deployment step**. It requires root and is
not applied automatically by the web server. After activating the Python update,
review the proposed configuration and deploy from the project directory:

```sh
sudo python3 apply-secops-login-proxy.py
```

The script refuses an unexpectedly changed site file, backs up the existing
`/etc/nginx/sites-available/secops`, installs the reviewed configuration, runs
`nginx -t` and reloads Nginx. It restores the previous configuration if validation
or reload fails. It does not restart the terminal or Guacamole services, change
credentials, or install packages. Keep any later host-specific Nginx edits when
manually merging this guard. The unauthenticated CA download on HTTP remains
available for local certificate trust setup.

Verify signed out that `/`, `/honeypot.html` and other workspaces go to login;
`/api/overview` returns 401; and, after the proxy step, direct terminal/Guacamole
URLs also go to login. Verify successful login, logout, expiry and deep links.

## Checks

`python3 -m unittest discover -s tests -q` includes portal authorization, cookies,
safe redirects, all existing API contracts and an isolated real Nginx auth-request
test. `python3 -m pytest -q tests/test_honeypot_receiver.py tests/test_honeypot_heatmap.py`
checks the independent sensor ingestion path. JavaScript syntax uses `node --check`.

`python3 tests/browser_portal_login.py` checks desktop/mobile login, bad passwords,
successful sign-in, return links, logout across tabs, back navigation, expiry and
unconfigured/unavailable authentication. `python3 tests/browser_honeypot_heatmap.py`
checks the existing receiver and heatmap UI after authentication. Browser checks
use temporary test credentials/state, Playwright and `/usr/bin/chromium`; they
never log in to production or submit synthetic production events.
