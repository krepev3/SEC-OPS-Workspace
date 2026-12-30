"""End-to-end login checks with temporary credentials and receiver state only."""
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import sys
import tempfile
import threading

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from admin_auth import AdminAuth
from honeypot_receiver import HoneypotReceiver
from portable_secops import PortableSecOpsHandler
from playwright.sync_api import sync_playwright, expect

PASSWORD='browser-fixture-password-12345'


def main():
    with tempfile.TemporaryDirectory(prefix='secops-login-browser-') as temporary:
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args): pass
        server=ThreadingHTTPServer(('127.0.0.1',0),lambda *args,**kwargs:Quiet(*args,directory=str(ROOT),**kwargs))
        server.admin_auth=AdminAuth(temporary);server.admin_auth.set_password(PASSWORD)
        server.honeypot=HoneypotReceiver(Path(temporary)/'receiver')
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        origin=f'http://127.0.0.1:{server.server_port}'
        errors=[];passed=[]
        try:
            with sync_playwright() as playwright:
                browser=playwright.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox'])
                context=browser.new_context(viewport={'width':1440,'height':1000})
                page=context.new_page();page.on('pageerror',lambda error:errors.append(str(error)))
                page.goto(origin+'/honeypot.html#event-history')
                page.wait_for_url('**/login.html?**')
                expect(page.locator('[data-login-submit]')).to_be_enabled()
                expect(page.locator('[data-portal-sidebar]')).to_have_count(0)
                page.screenshot(path='/tmp/secops-login-desktop.png')
                for width in [390,320]:
                    page.set_viewport_size({'width':width,'height':850})
                    assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                page.screenshot(path='/tmp/secops-login-mobile.png')
                passed.append('anonymous deep links show only login; desktop/mobile layout')
                password=page.locator('[data-login-password]')
                password.fill('wrong-fixture-password')
                page.locator('[data-login-reveal]').click()
                expect(password).to_have_attribute('type','text')
                page.locator('[data-login-submit]').click()
                expect(page.locator('[data-login-status]')).to_contain_text('incorrect')
                expect(password).to_have_value('');expect(password).to_have_attribute('type','password')
                password.fill(PASSWORD);page.locator('[data-login-submit]').click()
                page.wait_for_url('**/honeypot.html#event-history')
                expect(page.locator('[data-portal-logout]')).to_be_visible()
                expect(page.locator('[data-heatmap-status]')).to_contain_text('No configured sensors')
                cookies=context.cookies()
                assert len(cookies)==1 and cookies[0]['httpOnly'] and cookies[0]['sameSite']=='Strict'
                passed.append('wrong password, reveal/reset, successful login, deep-link return and session cookie')
                other=context.new_page();other.goto(origin+'/honeypot.html')
                expect(other.locator('[data-portal-logout]')).to_be_visible()
                page.goto(origin+'/osint.html')
                expect(page.locator('[data-portal-logout]')).to_be_visible()
                page.locator('[data-portal-logout]').click()
                page.wait_for_url('**/login.html?**');other.wait_for_url('**/login.html?**')
                assert page.request.get(origin+'/api/overview').status==401
                page.go_back()
                page.wait_for_url('**/login.html?**')
                expect(page.locator('[data-login-submit]')).to_be_enabled()
                passed.append('sign-out revokes the session, signs out other tabs, and blocks back navigation')
                password.fill(PASSWORD);page.locator('[data-login-submit]').click()
                page.wait_for_url('**/honeypot.html**')
                expect(page.locator('[data-portal-logout]')).to_be_visible()
                for session in server.admin_auth.sessions.values():session['deadline']=0
                page.evaluate("fetch('/api/overview').catch(()=>{})")
                page.wait_for_url('**/login.html?**')
                passed.append('expired sessions redirect and clear private content')
                server.admin_auth.path.unlink()
                page.reload()
                expect(page.locator('[data-login-status]')).to_contain_text('not configured')
                expect(page.locator('[data-login-submit]')).to_be_disabled()
                page.route('**/api/admin/session',lambda route:route.fulfill(status=503,content_type='application/json',body='{}'))
                page.reload()
                expect(page.locator('[data-login-retry]')).to_be_visible()
                expect(page.locator('[data-login-submit]')).to_be_disabled()
                passed.append('missing credentials and unavailable authentication fail closed')
                assert not errors,errors
                browser.close()
        finally:
            server.shutdown();server.server_close();thread.join()
        print(json.dumps({'passed':passed,'browserErrors':errors,'screenshots':['/tmp/secops-login-desktop.png','/tmp/secops-login-mobile.png']},indent=2))


if __name__=='__main__':main()
