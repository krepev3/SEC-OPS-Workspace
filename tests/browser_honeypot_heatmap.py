"""Browser checks against an isolated real receiver; never sends fixtures to production.

Run with a Python environment containing Playwright, pytest and jsonschema:
    python3 tests/browser_honeypot_heatmap.py
Uses installed /usr/bin/chromium. Screenshots are written under /tmp.
"""
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from honeypot_receiver import HoneypotReceiver
from portable_secops import PortableSecOpsHandler
from test_honeypot_receiver import event, envelope, health_event
from playwright.sync_api import sync_playwright, expect


def main():
    with tempfile.TemporaryDirectory(prefix='secops-heatmap-browser-') as temporary:
        receiver = HoneypotReceiver(Path(temporary) / 'state')
        token = secrets.token_urlsafe(32)
        receiver.provision('test-sensor', 'wlan0', token)
        receiver.provision('empty-sensor', 'eth0', secrets.token_urlsafe(32))
        now = datetime.now(timezone.utc)
        for sequence in range(1, 66):
            item = event(sequence)
            item['alert']['timestamp'] = (now-timedelta(minutes=1)).isoformat()
            item['alert']['severity'] = 1 if sequence <= 60 else 2 if sequence <= 64 else 3
            if sequence == 64:
                item['alert']['timestamp'] = (now-timedelta(days=3)).isoformat()
            raw, key = envelope(item)
            receiver.accept(raw, 'Bearer '+token, key)
        health = health_event(status='critical')
        health['affected_checks'] = [{'id': 'capture', 'status': 'critical', 'summary': 'Test capture observation', 'remediation': None}]
        raw, key = envelope(health); receiver.accept(raw, 'Bearer '+token, key)

        class Handler(PortableSecOpsHandler):
            def log_message(self, *args): pass

        server = ThreadingHTTPServer(('127.0.0.1', 0),
            lambda *args, **kwargs: Handler(*args, directory=str(ROOT), **kwargs))
        server.honeypot = receiver
        server.admin_auth = SimpleNamespace(configured=lambda:True, session=lambda value: {'expiresAt': 1}
                                             if value == 'browser-test' else None)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f'http://127.0.0.1:{server.server_port}'
        errors = []
        checks = []
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path='/usr/bin/chromium',
                                                      headless=True, args=['--no-sandbox'])
                context = browser.new_context(viewport={'width': 1512, 'height': 1100})
                context.add_cookies([{'name': 'secops-admin-local', 'value': 'browser-test',
                                      'url': base, 'httpOnly': True, 'sameSite': 'Strict'}])
                page = context.new_page()
                page.on('pageerror', lambda error: errors.append(str(error)))
                page.goto(base+'/honeypot.html#priority-heatmap')
                cards = page.locator('[data-heatmap-cards] strong')
                expect(cards).to_have_text(['60', '3', '1'])
                expect(page.locator('.priority-cell')).to_have_count(72)
                expect(page.locator('[data-receiver-events] .honeypot-event')).to_have_count(50)
                history = page.locator('[data-receiver-events]')
                rows = history.locator('.honeypot-log-row')
                assert history.evaluate('e=>e.getBoundingClientRect().height<=480')
                assert rows.first.evaluate('e=>!e.open && e.getBoundingClientRect().height<=42')
                expect(rows.first.locator('.honeypot-log-level')).to_have_text('Health')
                rows.first.locator('.honeypot-log-summary').click()
                expect(rows.first.locator('.honeypot-log-fields')).to_be_visible()
                expect(rows.first.locator('.honeypot-log-fields')).to_contain_text('capture: critical · Test capture observation')
                rows.first.locator('.honeypot-log-summary').press('Enter')
                expect(rows.first.locator('.honeypot-log-fields')).not_to_be_visible()
                alert_row = rows.nth(1)
                alert_row.locator('.honeypot-log-summary').click()
                expect(alert_row.locator('.honeypot-log-fields')).to_contain_text('Detection time')
                expect(alert_row.locator('.honeypot-log-fields')).to_contain_text('Received time')
                expect(alert_row.locator('.honeypot-log-message')).to_have_text('<script>not HTML</script>')
                alert_row.locator('.honeypot-log-evidence > summary').click()
                expect(alert_row.locator('pre')).to_be_visible()
                assert alert_row.locator('script').count() == 0
                # Exercise the established timer without a slow wall-clock wait.
                page.evaluate("""async () => {
                    const original = window.setTimeout;
                    window.setTimeout = (callback, delay, ...args) => original(callback, delay === 15000 ? 400 : delay, ...args);
                    document.querySelector('[data-receiver-refresh]').click();
                }""")
                page.wait_for_function("!document.querySelector('[data-receiver-refresh]').disabled")
                alert_row.locator('.honeypot-log-evidence > summary').focus()
                with page.expect_response(lambda response: '/api/honeypot/meercata/events?' in response.url):
                    history.evaluate('e=>e.scrollTop=60')
                page.wait_for_function("!document.querySelector('[data-receiver-refresh]').disabled")
                assert alert_row.evaluate('e=>e.open')
                assert alert_row.locator('.honeypot-log-evidence').evaluate('e=>e.open')
                expect(alert_row.locator('.honeypot-log-evidence > summary')).to_be_focused()
                assert history.evaluate('e=>e.scrollTop') == 60
                # Restore the production polling interval after checking its update behavior.
                page.reload()
                expect(cards).to_have_text(['60', '3', '1'])
                assert rows.first.evaluate('e=>!e.open')
                history.screenshot(path='/tmp/secops-history-desktop.png')
                checks.append('compact log rows; click/keyboard expansion; safe evidence; open state, focus and scroll survive polling')
                assert len(set(page.locator('.priority-card').evaluate_all(
                    '(cards)=>cards.map(c=>getComputedStyle(c).backgroundColor)'))) == 3
                assert page.locator('[data-heatmap-grid]').evaluate(
                    'e=>e.scrollWidth>0 && e.clientWidth>0')
                page.locator('[data-heatmap-root]').screenshot(path='/tmp/secops-heatmap-desktop.png')
                checks.append('real receiver counts; priority colors; original history preserved')

                page.locator('.priority-card[data-priority="1"]').click()
                popup = page.locator('[data-heatmap-dialog]')
                expect(popup).to_be_visible()
                expect(popup.locator('.honeypot-event')).to_have_count(50)
                expect(popup.locator('h3').first).to_have_text('P1 · <script>not HTML</script>')
                assert popup.locator('script').count() == 0
                expect(page.locator('[data-heatmap-dialog-status]')).to_contain_text('60 accepted alerts')
                assert 'Detection' in popup.locator('.honeypot-event-meta').first.inner_text()
                assert 'Received' in popup.locator('.honeypot-event-meta').first.inner_text()
                page.locator('[data-heatmap-older]').click()
                expect(popup.locator('.honeypot-event')).to_have_count(10)
                expect(page.locator('[data-heatmap-older]')).to_be_hidden()
                page.locator('[data-heatmap-newest]').click()
                expect(popup.locator('.honeypot-event')).to_have_count(50)
                page.keyboard.press('Escape')
                expect(popup).not_to_be_visible()
                expect(page.locator('.priority-card[data-priority="1"]')).to_be_focused()
                checks.append('popup evidence, safe text, independent pagination, Escape and focus')

                active = page.locator('.priority-cell[data-priority="1"]:not([data-intensity="0"])').first
                active.click()
                expect(popup.locator('.honeypot-event')).to_have_count(50)
                page.locator('[data-heatmap-close]').click()
                expect(active).to_be_focused()
                active.press('ArrowDown')
                assert page.evaluate('document.activeElement.dataset.priority') == '2'
                checks.append('cell drilldown and keyboard movement')

                page.locator('[data-heatmap-window]').select_option('7d')
                expect(page.locator('.priority-cell')).to_have_count(21)
                expect(cards).to_have_text(['60', '4', '1'])
                page.locator('[data-heatmap-window]').select_option('30d')
                expect(page.locator('.priority-cell')).to_have_count(90)
                expect(cards).to_have_text(['60', '4', '1'])
                page.locator('[data-heatmap-sensor]').select_option('empty-sensor')
                expect(cards).to_have_text(['0', '0', '0'])
                page.locator('.priority-card[data-priority="2"]').click()
                expect(page.locator('[data-heatmap-dialog-status]')).to_contain_text('0 accepted alerts')
                expect(popup.locator('.priority-empty')).to_contain_text('No accepted alerts')
                page.locator('[data-heatmap-close]').click()
                page.locator('[data-heatmap-sensor]').select_option('test-sensor')
                expect(cards).to_have_text(['60', '4', '1'])
                checks.append('7-day/30-day windows, sensor filtering, genuine zero and empty popup')

                for width in [768, 390, 320]:
                    page.set_viewport_size({'width': width, 'height': 900})
                    page.locator('[data-heatmap-refresh]').click()
                    expect(cards).to_have_text(['60', '4', '1'])
                    page.locator('[data-heatmap-root]').scroll_into_view_if_needed()
                    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'overflow at {width}'
                    assert rows.first.evaluate('e=>!e.open && e.getBoundingClientRect().height<=46')
                    assert history.evaluate('e=>e.scrollWidth>=e.clientWidth && e.getBoundingClientRect().height<=480')
                    rows.first.locator('.honeypot-log-summary').click()
                    expect(rows.first.locator('.honeypot-log-fields')).to_be_visible()
                    rows.first.locator('.honeypot-log-summary').click()
                    assert page.locator('[data-heatmap-grid]').evaluate('e=>e.scrollWidth>e.clientWidth')
                    assert page.locator('[data-heatmap-grid]').evaluate(
                        'e=>Math.abs(e.scrollWidth-e.clientWidth-e.scrollLeft)<4'), 'new view should show latest buckets'
                    page.locator('.priority-card[data-priority="3"]').click()
                    expect(popup.locator('.honeypot-event')).to_have_count(1)
                    assert popup.evaluate('e=>e.getBoundingClientRect().width<=innerWidth')
                    page.locator('[data-heatmap-close]').click()
                page.locator('[data-heatmap-root]').screenshot(path='/tmp/secops-heatmap-mobile.png')
                history.screenshot(path='/tmp/secops-history-mobile.png')
                checks.append('768px, 390px and 320px responsive layout and popup')

                # Simulate a registration removed from another session, both
                # with and without stored events. Keep the 30-day time window.
                page.set_viewport_size({'width': 1280, 'height': 900})
                event_filter = page.locator('[data-receiver-sensor]')
                heat_filter = page.locator('[data-heatmap-sensor]')
                for removed, remaining in [('test-sensor','empty-sensor'), ('empty-sensor','test-sensor')]:
                    event_filter.select_option(removed)
                    page.locator('[data-receiver-filters] button[type=submit]').click()
                    expect(page.locator('[data-receiver-refresh]')).to_be_enabled()
                    heat_filter.select_option(removed)
                    if removed == 'test-sensor':
                        page.locator('[data-receiver-older]').click()
                        expect(rows).to_have_count(16)
                    else:
                        expect(rows).to_have_count(0)
                        expect(cards).to_have_text(['0','0','0'])
                    registry = json.loads(receiver.settings.read_text())
                    old = registry['sensors'].pop(removed)
                    receiver.settings.write_text(json.dumps(registry))
                    page.locator('[data-receiver-refresh]').click()
                    page.locator('[data-heatmap-refresh]').click()
                    for dropdown in (event_filter,heat_filter):
                        expect(dropdown.locator('option')).to_have_text(['All sensors',remaining])
                        expect(dropdown).to_have_value('')
                    expect(rows).to_have_count(50)
                    expect(page.locator('[data-receiver-page]')).to_contain_text('Latest events')
                    expect(cards).to_have_text(['60','4','1'])
                    expect(page.locator('[data-heatmap-window]')).to_have_value('30d')
                    registry['sensors'][removed] = old
                    receiver.settings.write_text(json.dumps(registry))
                    page.locator('[data-receiver-refresh]').click()
                    page.locator('[data-heatmap-refresh]').click()
                    for dropdown in (event_filter,heat_filter):
                        expect(dropdown.locator('option')).to_have_count(3)
                        expect(dropdown.locator('option[value="'+removed+'"]')).to_have_count(1)
                checks.append('removed sensors disappear, stale filters reset and re-registered sensors appear once')

                # Backend failures and expired sessions must discard displayed evidence.
                page.route('**/api/honeypot/meercata/heatmap?**', lambda route: route.fulfill(
                    status=503, content_type='application/json', body=json.dumps({'message': 'Receiver storage is unavailable.'})))
                page.locator('[data-heatmap-refresh]').click()
                expect(cards).to_have_text(['—', '—', '—'])
                expect(page.locator('[data-heatmap-status]')).to_contain_text('storage is unavailable')
                page.unroute('**/api/honeypot/meercata/heatmap?**')
                page.locator('[data-heatmap-refresh]').click()
                expect(cards).to_have_text(['60', '4', '1'])
                context.clear_cookies()
                page.locator('.priority-card[data-priority="1"]').click()
                page.wait_for_url('**/login.html?**')
                expect(page.locator('[data-heatmap-events]')).to_have_count(0)
                checks.append('storage unavailable and expired-session privacy clearing')

                context.add_cookies([{'name': 'secops-admin-local', 'value': 'browser-test', 'url': base}])
                server.honeypot = HoneypotReceiver(Path(temporary) / 'unconfigured')
                page.goto(base+'/honeypot.html#priority-heatmap')
                expect(page.locator('[data-heatmap-status]')).to_contain_text('No configured sensors')
                expect(cards).to_have_text(['—', '—', '—'])
                expect(page.locator('.priority-card')).to_have_count(3)
                assert all(page.locator('.priority-card').nth(i).is_disabled() for i in range(3))
                assert not server.honeypot.root.exists()
                checks.append('unconfigured receiver is unknown, without creating state')
                assert not errors, errors
                browser.close()
        finally:
            server.shutdown(); server.server_close(); thread.join()
        print(json.dumps({'passed': checks, 'browserErrors': errors,
                          'screenshots': ['/tmp/secops-heatmap-desktop.png', '/tmp/secops-heatmap-mobile.png',
                                          '/tmp/secops-history-desktop.png', '/tmp/secops-history-mobile.png']}, indent=2))


if __name__ == '__main__':
    main()
