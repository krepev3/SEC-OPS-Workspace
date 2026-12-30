"""Exercise the 10 s poll and private sensor data in a disposable SEC//OPS portal."""
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
import json
import os
import secrets
import sys
import tempfile
import threading
import time

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from honeypot_receiver import HoneypotReceiver, CAPTURE_PATH, canonical
from portable_secops import PortableSecOpsHandler


def main():
    with tempfile.TemporaryDirectory() as tmp:
        receiver = HoneypotReceiver(Path(tmp)/'state')
        token = secrets.token_urlsafe(32)
        receiver.provision("test-sensor", "eth1", token)
        network = dict(link="up", kind="ethernet", addresses=["192.0.2.10/24", "2001:db8::4/64"],
                       gateway4="192.0.2.1", gateway6="fe80::1", dns=["192.0.2.1", "fe80::5"])
        def sample(ms, packets, drops):
            receiver.accept_capture(canonical(dict(schema_version=1, available=True, interface="eth1",
                sampled_ms=ms, network=network, epoch="a"*64, source="iface-stat", packets=packets, drops=drops,
                warning=1, critical=5)), "Bearer "+token)
        t = time.time_ns()//1_000_000
        sample(t-15000, 9000, 150)
        sample(t-5000, 10000, 150)
        class Handler(PortableSecOpsHandler):
            def log_message(self, *args): pass
        server = ThreadingHTTPServer(('127.0.0.1', 0),
            lambda *args, **kwargs: Handler(*args, directory=str(ROOT), **kwargs))
        server.honeypot = receiver
        server.meercata_admin = SimpleNamespace(connection=lambda: {'hostname':'receiver.example'})
        server.admin_auth = SimpleNamespace(configured=lambda: True,
                 session=lambda value: {'expiresAt':1} if value=='browser-test' else None)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = 'http://127.0.0.1:' + str(server.server_port)
        errors = []
        polls = []
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path='/usr/bin/chromium', headless=True)
                context = browser.new_context(viewport={'width':1440,'height':950})
                context.add_cookies([{'name':'secops-admin-local','value':'browser-test','url':base,'httpOnly':True}])
                page = context.new_page()
                page.on('pageerror', lambda e: errors.append(str(e)))
                page.on('request', lambda r: polls.append(time.monotonic()) if r.url.endswith(CAPTURE_PATH) else None)
                page.goto(base+'/honeypot.html#sensors-title')
                panel = page.locator('[aria-labelledby="sensors-title"]')
                shot = Path(os.environ.get('CAPTURE_SCREENSHOTS',tmp))
                dialog = page.locator('[data-receiver-dialog]')
                first = page.locator('[data-capture-sensor="test-sensor"]')
                ip = first.locator('.sensor-ip')
                expect(first).to_have_attribute('data-state','healthy')
                expect(first).to_contain_text('0.0000% drop')
                expect(ip).to_have_text('192.0.2.10')
                assert '192.0.2.10' in first.get_attribute('aria-label')
                healthy_color = first.locator('.sensor-status').evaluate('el => getComputedStyle(el).color')
                expect(panel).to_contain_text('External network')
                expect(panel).to_contain_text('SEC//OPS')
                expect(panel).to_contain_text('1 of 1 reporting')
                expect(panel.locator('.external-link')).to_have_count(1)
                expect(panel.locator('.report-link')).to_have_count(1)
                expect(dialog).not_to_be_visible()
                panel.screenshot(path=shot/'capture.png')
                globe = panel.locator('[data-receiver-globe]')
                net = page.locator('[data-receiver-network-dialog]')
                select = net.locator('select')
                expect(globe).to_contain_text('2 DNS servers')
                globe.focus()
                page.keyboard.press('Enter')
                expect(net).to_be_visible()
                expect(net).to_contain_text('Ethernet · Link up')
                expect(net).to_contain_text('fe80::5')
                expect(net).to_contain_text('192.0.2.10/24')
                expect(net).to_contain_text('MYT')
                expect(select).to_have_value('test-sensor')
                net.screenshot(path=shot/'network.png')
                page.keyboard.press('Escape')
                expect(globe).to_be_focused()
                page.set_viewport_size({'width':390,'height':844})
                panel.screenshot(path=shot/'one-mobile.png')
                globe.click()
                net.screenshot(path=shot/'network-mobile.png')
                net.locator('[data-receiver-network-close]').click()
                page.set_viewport_size({'width':1440,'height':950})
                first.click()
                expect(dialog).to_be_visible()
                expect(dialog).to_contain_text('test-sensor')
                expect(dialog).to_contain_text('eth1')
                expect(dialog).to_contain_text('192.0.2.10/24')
                expect(dialog).to_contain_text('2001:db8::4/64')
                expect(dialog).to_contain_text('1.5000%')
                expect(dialog.locator('.capture-value')).to_have_text('0.0000%')
                dialog.screenshot(path=shot/'inspector.png')
                network['addresses'] = ['2001:db8::4/64', '192.0.2.11/24']
                sample(t+5000, 11000, 205)
                expect(dialog.locator('.capture-value')).to_have_text('5.5000%',timeout=13500)
                expect(ip).to_have_text('192.0.2.11')
                expect(dialog).to_contain_text('192.0.2.11/24')
                expect(dialog).not_to_contain_text('192.0.2.10')
                expect(first).to_have_attribute('data-state','critical')
                assert first.locator('.sensor-status').evaluate('el => getComputedStyle(el).color') != healthy_color
                expect(dialog).to_contain_text('Critical')
                assert len(polls)>=2 and 9 < polls[1]-polls[0] < 12
                page.keyboard.press('Escape')
                expect(dialog).not_to_be_visible()
                expect(first).to_be_focused()
                receiver.provision('another-sensor','wlan0',secrets.token_urlsafe(32))
                page.locator('[data-receiver-refresh]').click()
                second = page.locator('[data-capture-sensor="another-sensor"]')
                expect(second).to_contain_text('Awaiting report')
                expect(second.locator('.sensor-ip')).to_be_empty()
                expect(panel.locator('.silent-link')).to_have_count(1)
                expect(panel).to_contain_text('1 of 2 reporting')
                panel.screenshot(path=shot/'capture-two.png')
                globe.click()
                select.select_option('another-sensor')
                expect(net).to_contain_text('Awaiting the first report')
                expect(net).not_to_contain_text('192.0.2.10')
                select.select_option('test-sensor')
                expect(net).to_contain_text('fe80::5')
                network['dns'] = ['203.0.113.53']
                ipv6 = '2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff'
                network['addresses'] = [ipv6 + '/64']
                sample(time.time_ns()//1_000_000, 12000, 205)
                select.focus()
                expect(net).to_contain_text('203.0.113.53',timeout=13000)
                expect(net).not_to_contain_text('fe80::5')
                expect(select).to_be_focused()
                expect(ip).to_have_text(ipv6)
                page.keyboard.press('Escape')
                second.focus()
                page.keyboard.press('Enter')
                expect(dialog).to_contain_text('another-sensor')
                expect(dialog).to_contain_text('No report from this sensor yet')
                expect(dialog).not_to_contain_text('5.5000%')
                expect(dialog).not_to_contain_text(ipv6)
                page.mouse.click(8,8)
                expect(dialog).not_to_be_visible()
                page.set_viewport_size({'width':390,'height':850})
                panel.screenshot(path=shot/'capture-mobile.png')
                assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                assert first.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                first.click()
                expect(dialog).to_be_visible()
                expect(dialog).to_contain_text(ipv6 + '/64')
                assert dialog.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                dialog.screenshot(path=shot/'inspector-mobile.png')
                receiver.capture_reports['test-sensor']['expires']=time.monotonic()-1
                page.evaluate("document.querySelector('[data-receiver-refresh]').click()")
                expect(first).to_have_attribute('data-state','stale')
                expect(ip).to_be_empty()
                assert ipv6 not in first.get_attribute('aria-label')
                expect(dialog).not_to_contain_text(ipv6)
                expect(dialog.locator('.capture-value')).to_have_text('—')
                expect(dialog).to_contain_text('Stale')
                expect(panel.locator('.report-link')).to_have_count(0)
                expect(panel.locator('.silent-link')).to_have_count(2)
                expect(panel).to_contain_text('0 of 2 reporting')
                dialog.locator('[data-receiver-close]').click()
                expect(first).to_be_focused()
                globe.click()
                select.select_option('test-sensor')
                expect(net).to_contain_text('Report expired')
                expect(net).not_to_contain_text('203.0.113.53')
                page.keyboard.press('Escape')
                for i in range(30):
                    receiver.provision('branch-'+str(i)+'-'+'a'*53, 'ethernet-123456',secrets.token_urlsafe(32))
                page.locator('[data-receiver-refresh]').click()
                expect(panel.locator('[data-capture-sensor]')).to_have_count(32)
                last = panel.locator('[data-capture-sensor]').last
                for width in (320,768,1024,1440):
                    page.set_viewport_size({'width':width,'height':780})
                    last.scroll_into_view_if_needed()
                    assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                    assert last.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
                    assert panel.locator('.topology-links path').count() >= 2
                    panel.screenshot(path=shot/f'many-{width}.png')
                last.click()
                expect(dialog).to_contain_text('branch-')
                expect(dialog).to_contain_text('ethernet-123456')
                registry=json.loads(receiver.settings.read_text())
                del registry['sensors'][last.get_attribute('data-capture-sensor')]
                receiver.settings.write_text(json.dumps(registry))
                page.evaluate("document.querySelector('[data-receiver-refresh]').click()")
                expect(dialog).not_to_be_visible()
                expect(panel.locator('[data-capture-sensor]')).to_have_count(31)
                assert token not in page.content()
                globe.click()
                context.clear_cookies()
                page.evaluate("document.querySelector('[data-receiver-refresh]').click()")
                expect(first).to_have_count(0)
                expect(dialog).not_to_be_visible()
                expect(net).not_to_be_visible()
                expect(select.locator('option')).to_have_count(0)
                expect(panel.locator('[data-receiver-map]')).to_be_hidden()
                assert not errors,errors
                print('Topology, live changes, focus, dialog, stale links and sign-out passed. Poll %.2f s' % (polls[1]-polls[0]))
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__=='__main__':
    main()
