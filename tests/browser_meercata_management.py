"""API management browser checks. All credentials, sensors and events are temporary."""
from http.server import ThreadingHTTPServer
from datetime import datetime, timezone
from pathlib import Path
import json
import secrets
import shutil
import sys
import tempfile
import threading

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from admin_auth import AdminAuth
from honeypot_receiver import HoneypotReceiver, ReceiverError
from integration_settings import IntegrationSettings
from meercata_management import MeercataManagement
from portable_secops import PortableSecOpsHandler
from tool_links import ToolLinks
from test_honeypot_receiver import event, envelope
from playwright.sync_api import sync_playwright, expect


def main():
    with tempfile.TemporaryDirectory(prefix='secops-meercata-ui-') as temporary:
        state=Path(temporary);shutil.copy2(ROOT/'catalog.js',state/'catalog.js')
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args):pass
            def handle(self):
                try:super().handle()
                except ConnectionError:pass  # Browser navigation can cancel an in-flight status request.
        server=ThreadingHTTPServer(('127.0.0.1',0),lambda *args,**kwargs:Quiet(*args,directory=str(ROOT),**kwargs))
        server.admin_auth=AdminAuth(state);server.admin_auth.set_password('test-browser-password-12345')
        session,_=server.admin_auth.login('test-browser-password-12345','fixture')
        server.honeypot=HoneypotReceiver(state/'receiver')
        original=secrets.token_urlsafe(32);server.honeypot.provision('existing-sensor','wlan0',original)
        item=event()
        item['alert']['timestamp']=datetime.now(timezone.utc).isoformat()
        raw,key=envelope(item);server.honeypot.accept(raw,'Bearer '+original,key)
        server.meercata_admin=MeercataManagement(server.honeypot,'api.example.test')
        server.integrations=IntegrationSettings(state);server.tool_links=ToolLinks(state)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        origin=f'http://127.0.0.1:{server.server_port}'
        errors=[];checks=[]
        try:
            with sync_playwright() as playwright:
                browser=playwright.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
                context=browser.new_context(viewport={'width':1512,'height':1100})
                context.add_cookies([{'name':'secops-admin-local','value':session,'url':origin,'httpOnly':True,'sameSite':'Strict'}])
                page=context.new_page();page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(origin+'/maintenance.html#meercata-api')
                root=page.locator('[data-meercata-admin]');popup=page.locator('[data-meercata-dialog]')
                expect(page.locator('[data-meercata-summary]')).to_contain_text('1 enabled / 1 registered')
                expect(page.locator('[data-meercata-endpoint]')).to_have_text('https://api.example.test/api/honeypot/meercata/events')
                expect(page.locator('[data-meercata-hostname]')).to_have_text('api.example.test')
                expect(root.get_by_role('button',name='Add sensor',exact=True)).to_be_enabled()
                existing=page.locator('.meercata-sensor[data-sensor="existing-sensor"]')
                expect(existing.locator('[data-meercata-action="reveal"]')).to_be_disabled()
                assert original not in page.content()
                assert server.honeypot.authenticate('Bearer '+original)[0]=='existing-sensor'
                registry_before=server.honeypot.settings.read_bytes()
                existing.locator('[data-meercata-action="hostname"]').click()
                page.locator('[data-meercata-hostname-input]').fill('sensor01.example.test')
                page.locator('[data-meercata-hostname-form] button[type="submit"]').click()
                expect(popup).not_to_be_visible()
                expect(existing).to_contain_text('sensor01.example.test · configured')
                expect(existing).to_contain_text('api.example.test')
                existing.locator('[data-meercata-action="import"]').click()
                page.locator('[data-meercata-import-token]').fill('a'*43)
                page.locator('[data-meercata-import-form] button[type="submit"]').click()
                expect(page.locator('[data-meercata-dialog-message]')).to_contain_text('does not match')
                expect(page.locator('[data-meercata-import-token]')).to_have_value('')
                page.locator('[data-meercata-import-token]').fill(original)
                page.locator('[data-meercata-import-form] button[type="submit"]').click()
                expect(popup).not_to_be_visible()
                expect(existing.locator('[data-meercata-action="reveal"]')).to_be_enabled()
                existing.locator('[data-meercata-action="reveal"]').click()
                expect(page.locator('[data-meercata-token]')).to_have_value(original)
                expect(page.locator('[data-meercata-token]')).to_have_attribute('type','text')
                page.locator('[data-meercata-close]').click()
                expect(page.locator('[data-meercata-token]')).to_have_value('')
                assert server.honeypot.settings.read_bytes()==registry_before
                checks.append('sensor/API hostnames, verified import and administrator key reveal preserve the active credential')
                root.screenshot(path='/tmp/secops-meercata-management-desktop.png')
                checks.append('existing sensor inventory, endpoint and actual delivery counts without exposing or changing its token')
                root.locator('.meercata-manual summary').click()
                page.locator('[data-meercata-sensor-id]').fill('branch02')
                page.locator('[data-meercata-sensor-hostname]').fill('branch02-host')
                page.locator('[data-meercata-interface]').fill('wlan0')
                assert page.locator('[data-meercata-register]').evaluate('e=>e.checkValidity()')
                page.locator('[data-meercata-create]').click()
                expect(popup).to_be_visible()
                expect(page.locator('[data-meercata-secret-panel]')).to_be_visible()
                token=page.locator('[data-meercata-token]').input_value()
                assert len(token)==43 and token!=original
                expect(page.locator('[data-meercata-token]')).to_have_attribute('type','password')
                assert server.honeypot.authenticate('Bearer '+token)[0]=='branch02'
                page.locator('[data-meercata-reveal]').click()
                expect(page.locator('[data-meercata-token]')).to_have_attribute('type','text')
                page.locator('[data-meercata-close]').click()
                expect(page.locator('[data-meercata-token]')).to_have_value('')
                assert token not in page.content()
                expect(page.locator('[data-meercata-summary]')).to_contain_text('2 enabled / 2 registered')
                checks.append('register a temporary sensor, encrypted key copy and clear on close')
                sensor=page.locator('.meercata-sensor[data-sensor="branch02"]')
                expect(sensor).to_contain_text('branch02-host · configured')
                page.evaluate("window.meercataTestSchedule=window.setTimeout;window.setTimeout=(fn,ms,...args)=>window.meercataTestSchedule(fn,ms===60000?800:ms,...args)")
                sensor.locator('[data-meercata-action="reveal"]').click()
                expect(page.locator('[data-meercata-token]')).to_have_value(token)
                expect(popup).not_to_be_visible()
                expect(page.locator('[data-meercata-token]')).to_have_value('')
                page.evaluate('window.setTimeout=window.meercataTestSchedule;delete window.meercataTestSchedule')
                checks.append('saved keys can be re-opened and are automatically hidden after the reveal interval')
                sensor.locator('[data-meercata-action="rotate"]').click()
                page.locator('[data-meercata-confirmation]').fill('incorrect')
                page.locator('[data-meercata-confirm-submit]').click()
                expect(page.locator('[data-meercata-dialog-message]')).to_contain_text('exact sensor ID')
                assert server.honeypot.authenticate('Bearer '+token)[0]=='branch02'
                page.locator('[data-meercata-confirmation]').fill('branch02')
                page.locator('[data-meercata-confirm-submit]').click()
                expect(page.locator('[data-meercata-secret-panel]')).to_be_visible()
                replacement=page.locator('[data-meercata-token]').input_value()
                assert len(replacement)==43 and replacement!=token
                try:server.honeypot.authenticate('Bearer '+token)
                except ReceiverError:pass
                else:raise AssertionError('Previous token remained usable after replacement')
                page.keyboard.press('Escape')
                expect(popup).not_to_be_visible()
                expect(page.locator('[data-meercata-token]')).to_have_value('')
                sensor.locator('[data-meercata-action="revoke"]').click()
                page.locator('[data-meercata-confirmation]').fill('branch02')
                page.locator('[data-meercata-confirm-submit]').click()
                expect(popup).not_to_be_visible()
                expect(sensor.locator('.meercata-access')).to_have_text('Access revoked')
                assert server.honeypot.snapshot()['total']==1
                checks.append('typed confirmation, replacement invalidates the old token, revocation retains history')
                sensor.locator('[data-meercata-action="rotate"]').click()
                page.locator('[data-meercata-confirmation]').fill('branch02')
                page.locator('[data-meercata-confirm-submit]').click()
                expect(page.locator('[data-meercata-secret-panel]')).to_be_visible()
                hidden_token=page.locator('[data-meercata-token]').input_value()
                page.evaluate("Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'))")
                expect(page.locator('[data-meercata-token]')).to_have_value('')
                expect(popup).not_to_be_visible()
                assert hidden_token not in page.content()
                page.evaluate("Object.defineProperty(document,'hidden',{configurable:true,value:false});document.dispatchEvent(new Event('visibilitychange'))")
                expect(page.locator('[data-meercata-summary]')).to_contain_text('2 enabled / 2 registered')
                checks.append('hidden tabs clear one-time tokens and revalidate on return')
                for width in [768,390,320]:
                    page.set_viewport_size({'width':width,'height':950});root.scroll_into_view_if_needed()
                    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth'),f'overflow at {width}'
                root.screenshot(path='/tmp/secops-meercata-management-mobile.png')
                checks.append('responsive management at 768px, 390px and 320px')
                page.route('**/api/admin/meercata',lambda route:route.fulfill(status=503,content_type='application/json',body='{"message":"Meercata API settings are unavailable."}'))
                page.locator('[data-meercata-refresh]').click()
                expect(page.locator('[data-meercata-message]')).to_contain_text('unavailable')
                expect(page.locator('[data-meercata-create]')).to_be_disabled()
                expect(page.locator('.meercata-sensor')).to_have_count(0)
                page.unroute('**/api/admin/meercata')
                page.locator('[data-meercata-refresh]').click()
                expect(page.locator('[data-meercata-summary]')).to_contain_text('2 enabled / 2 registered')
                remove=sensor.get_by_role('button',name='Delete sensor',exact=True)
                remove.click()
                confirm=page.locator('[data-meercata-confirm-submit]')
                field=page.locator('[data-meercata-confirmation]')
                expect(popup).to_contain_text('Saved events stay in Honeypot')
                field.fill('existing-sensor')
                expect(confirm).to_be_disabled()
                page.keyboard.press('Escape')
                expect(popup).not_to_be_visible()
                assert server.honeypot.authenticate('Bearer '+hidden_token)[0]=='branch02'
                remove.click()
                expect(field).to_have_value('')
                assert popup.evaluate('e=>e.scrollWidth<=e.clientWidth')
                field.fill('branch02')
                confirm.click()
                expect(sensor).to_have_count(0)
                expect(page.locator('[data-meercata-feedback]')).to_contain_text('Deleted branch02')
                assert server.honeypot.authenticate('Bearer '+original)[0]=='existing-sensor'
                checks.append('delete confirmation, cancel and removal of only the selected sensor at 320px')
                page.set_viewport_size({'width':1280,'height':900})
                page.goto(origin+'/honeypot.html#priority-heatmap')
                filters = [page.locator('[data-receiver-sensor]'), page.locator('[data-heatmap-sensor]')]
                for dropdown in filters:
                    expect(dropdown.locator('option')).to_have_text(['All sensors', 'existing-sensor'])
                    dropdown.select_option('existing-sensor')
                expect(page.locator('[data-heatmap-cards] strong').first).to_have_text('1')
                page.locator('[data-receiver-card-manage]').click()
                existing.locator('[data-meercata-action="delete"]').click()
                field.fill('existing-sensor')
                confirm.click()
                expect(page.locator('[data-meercata-summary]')).to_contain_text('0 enabled / 0 registered')
                expect(page.locator('.meercata-sensor')).to_have_count(0)
                assert not server.meercata_admin.secrets.read()
                page.locator('[data-receiver-manager-close]').click()
                expect(page.locator('[data-receiver-state]')).to_have_text('History only')
                expect(page.locator('[data-receiver-events] .honeypot-event')).to_have_count(1)
                for dropdown in filters:
                    expect(dropdown.locator('option')).to_have_text(['All sensors'])
                    expect(dropdown).to_have_value('')
                page.reload()
                expect(page.locator('[data-heatmap-cards] strong').first).to_have_text('1')
                for dropdown in filters:
                    expect(dropdown.locator('option')).to_have_text(['All sensors'])
                page.locator('[data-heatmap-cards] button').first.click()
                expect(page.locator('[data-heatmap-events]')).to_contain_text('existing-sensor')
                page.locator('[data-heatmap-close]').click()
                page.get_by_role('link',name='Manage sensors and API access').click()
                expect(page.locator('[data-meercata-summary]')).to_contain_text('0 enabled / 0 registered')
                checks.append('last sensor removed from both dropdowns while retained events and heatmap evidence remain available')
                context.clear_cookies();page.locator('[data-meercata-refresh]').click()
                page.wait_for_url('**/login.html?**')
                assert token not in page.content() and replacement not in page.content()
                checks.append('unavailable settings fail closed; expired sessions return to login')
                assert not errors,errors
                browser.close()
        finally:
            server.shutdown();server.server_close();thread.join()
        print(json.dumps({'passed':checks,'browserErrors':errors,'screenshots':['/tmp/secops-meercata-management-desktop.png','/tmp/secops-meercata-management-mobile.png']},indent=2))


if __name__=='__main__':main()
