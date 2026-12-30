"""Check direct manipulation and sensor management in an isolated portal."""
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from admin_auth import AdminAuth
from honeypot_receiver import HoneypotReceiver, canonical
from integration_settings import IntegrationSettings
from meercata_management import MeercataManagement
from portable_secops import PortableSecOpsHandler
from tool_links import ToolLinks
from test_honeypot_receiver import event, envelope


class Handler(PortableSecOpsHandler):
    def log_message(self, *args):
        pass


def position(button):
    return button.evaluate("""el => {
      const r=el.getBoundingClientRect(), parent=el.closest('.topology-canvas').getBoundingClientRect();
      return [r.left-parent.left, r.top-parent.top];
    }""")


def near(button, point):
    assert all(abs(a-b)<2 for a,b in zip(position(button),point)), (position(button), point)


def center(button):
    box = button.bounding_box()
    return box['x'] + box['width']/2, box['y'] + box['height']/2


def frame(page):
    page.evaluate('() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done(true))))')


def check(page, origin, shot, receiver_state):
    page.goto(origin+'/honeypot.html#sensors-title')
    panel = page.locator('[data-receiver-map]')
    sensor = page.locator('[data-capture-sensor="branch.02"]')
    other = page.locator('[data-capture-sensor="branch.01"]')
    hub = page.locator('[data-receiver-portal]')
    globe = page.locator('[data-receiver-globe]')
    dialog = page.locator('[data-receiver-dialog]')
    reset = page.locator('[data-receiver-reset]')
    expect(sensor).to_have_attribute('data-state','baseline')
    frame(page)
    original = [position(el) for el in (sensor, other, globe, hub)]
    def move(button, dx, dy, cancel=False):
        old = position(button)
        x, y = center(button.locator('.sensor-symbol, .endpoint-symbol'))
        paths = panel.locator('.topology-links path')
        previous = paths.evaluate_all('items => items.map(el => el.getAttribute("d"))')
        page.mouse.move(x,y)
        page.mouse.down()
        page.mouse.move(x+dx, y+dy, steps=8)
        frame(page)
        assert paths.evaluate_all('items => items.map(el => el.getAttribute("d"))') != previous
        if cancel:
            page.keyboard.press('Escape')
        page.mouse.up()
        frame(page)
        expect(page.locator('dialog[open]')).to_have_count(0)
        near(button, old if cancel else (old[0]+dx,old[1]+dy))

    viewport = panel.locator('[data-receiver-viewport]')
    expand = panel.locator('[data-receiver-expand]')
    fit = panel.locator('[data-receiver-fit]')
    scale = panel.locator('[data-receiver-zoom-value]')
    plus = panel.locator('[data-receiver-zoom-in]')
    minus = panel.locator('[data-receiver-zoom-out]')
    actual = panel.locator('[data-receiver-zoom-reset]')
    canvas = panel.locator('[data-receiver-canvas]')

    def scroll():
        return viewport.evaluate('el=>[el.scrollLeft,el.scrollTop]')

    def connected(button):
        # SVG geometry is in map units. Its endpoint must meet the actual
        # rendered button edge even after zoom, panning and repositioning.
        assert button.evaluate("""el => {
          const r = el.getBoundingClientRect();
          const paths = [...el.closest('.topology-canvas').querySelectorAll('path.external-link,path.report-link,path.silent-link')];
          const meets = path => {
            const p = path.getPointAtLength(path.getTotalLength()).matrixTransform(path.getScreenCTM());
            return (Math.abs(p.x-r.left)<2 || Math.abs(p.x-r.right)<2) && Math.abs(p.y-r.top-r.height/2)<2;
          };
          return paths.filter(meets).length === 2;
        }""")

    assert viewport.bounding_box()['height'] >= 480
    base = sensor.bounding_box()['width']
    plus.click()
    plus.click()
    frame(page)
    expect(scale).to_have_text('150%')
    assert abs(sensor.bounding_box()['width'] - 1.5*base) < 1
    connected(sensor)
    saved_zoom_scroll = scroll()
    assert min(saved_zoom_scroll) > 0
    # Drag the empty background. Node layout must be unaffected.
    x, y = center(viewport)
    page.mouse.move(x-315, y-80)
    page.mouse.down()
    page.mouse.move(x-365, y-120, steps=6)
    page.mouse.up()
    frame(page)
    assert all(abs(end-start-step)<2 for start,end,step in zip(saved_zoom_scroll,scroll(),[50,40]))
    expect(reset).to_be_disabled()
    connected(sensor)
    move(sensor, 45, -30)
    connected(sensor)
    panel.screenshot(path=shot/'zoom.png')
    expect(page.locator('dialog[open]')).to_have_count(0)
    sensor.click()
    expect(dialog).to_contain_text('branch.02')
    page.keyboard.press('Escape')
    minus.click()
    expect(scale).to_have_text('125%')
    actual.click()
    frame(page)
    near(sensor,(original[0][0]+30,original[0][1]-20))
    reset.click()
    frame(page)
    near(sensor, original[0])
    minus.click()
    frame(page)
    expect(scale).to_have_text('75%')
    assert abs(sensor.bounding_box()['width'] - .75*base) < 1
    connected(sensor)
    move(other, 36, 15)
    connected(other)
    reset.click()
    fit.click()
    expect(scale).to_have_text('100%')
    viewport.focus()
    page.keyboard.press('=')
    expect(scale).to_have_text('125%')
    page.keyboard.press('0')
    expect(scale).to_have_text('100%')
    # Wheel zoom remains anchored on the cursor. Regular page scrolling
    # and browser shortcuts outside this map retain their default behaviour.
    x,y = center(sensor.locator('.sensor-symbol'))
    page.mouse.move(x,y)
    page.keyboard.down('Control')
    page.mouse.wheel(0,-100)
    page.keyboard.up('Control')
    expect(scale).not_to_have_text('100%')
    frame(page)
    x1,y1 = center(sensor.locator('.sensor-symbol'))
    assert abs(x1-x)<2 and abs(y1-y)<2
    connected(sensor)
    viewport.focus()
    for _ in range(8):
        page.keyboard.press('=')
    expect(scale).to_have_text('250%')
    expect(plus).to_be_disabled()
    page.keyboard.press('0')
    expand.click()
    frame(page)
    expect(expand).to_have_attribute('aria-expanded','true')
    assert viewport.bounding_box()['height'] > 760
    assert viewport.bounding_box()['width'] >= 1435
    plus.click()
    frame(page)
    connected(sensor)
    panel.screenshot(path=shot/'expanded.png')
    panel.locator('.sensor-manage[aria-label="Manage sensor branch.02"]').click()
    expect(page.locator('[data-receiver-manager] .meercata-sensor')).to_have_attribute('data-sensor','branch.02')
    page.keyboard.press('Escape')
    expect(expand).to_have_attribute('aria-expanded','true')
    page.keyboard.press('Escape')
    frame(page)
    expect(expand).to_have_attribute('aria-expanded','false')
    expect(scale).to_have_text('125%')
    actual.click()
    frame(page)
    near(sensor, original[0])

    move(sensor, 80, 24)
    near(other, original[1])
    move(globe, 86, -100)
    move(hub, -60, 42)
    move(sensor, -60, 44, cancel=True)
    expect(reset).to_be_enabled()
    custom = [position(el) for el in (sensor, other, globe, hub)]
    panel.screenshot(path=shot/'moved.png')
    expect(sensor).to_have_attribute('data-state','baseline')
    saved = page.evaluate('sessionStorage.getItem("secops.honeypot.positions.v1")')
    assert 'branch' not in saved and len(json.loads(saved))==3
    page.reload()
    expect(sensor).to_be_visible()
    expect(reset).to_be_enabled()
    frame(page)
    for el, expected in zip((sensor, other, globe, hub), custom):
        near(el,expected)
    sensor.focus()
    page.keyboard.press('ArrowLeft')
    frame(page)
    near(sensor,(custom[0][0]-12,custom[0][1]))
    x,y = center(sensor.locator('.sensor-symbol'))
    page.mouse.move(x,y)
    page.mouse.down()
    page.mouse.move(0,0,steps=6)
    page.mouse.up()
    frame(page)
    near(sensor,(12,12))
    expect(dialog).not_to_be_visible()
    hub.click()
    receiver = page.locator('[data-receiver-portal-dialog]')
    expect(receiver).to_contain_text('api.example.test')
    manager = page.locator('[data-receiver-manager]')
    cards = manager.locator('.meercata-sensor')
    close = manager.locator('[data-receiver-manager-close]')
    gear = page.locator('.sensor-manage[aria-label="Manage sensor branch.02"]')
    expect(page.locator('a[href="/maintenance.html#meercata-api"]')).to_be_visible()
    receiver.locator('[data-receiver-portal-manage]').click()
    expect(cards).to_have_count(2)
    expect(manager.locator('[data-meercata-pair-new]')).to_be_enabled()
    manager.screenshot(path=shot/'inventory.png')
    page.keyboard.press('Escape')
    expect(manager).not_to_be_visible()
    expect(receiver).to_be_visible()
    receiver.screenshot(path=shot/'receiver.png')
    receiver.get_by_role('button',name='Refresh status').click()
    expect(receiver.locator('[data-receiver-portal-refresh]')).to_be_enabled()
    page.keyboard.press('Escape')
    sensor.click()
    expect(dialog).to_contain_text('branch.02')
    dialog.locator('[data-receiver-inspector-network]').click()
    expect(page.locator('[data-receiver-network-sensor]')).to_have_value('branch.02')
    page.locator('[data-receiver-network-sensor]').select_option('branch.01')
    page.locator('[data-receiver-network-manage]').click()
    expect(cards).to_have_count(1)
    expect(cards).to_have_attribute('data-sensor','branch.01')
    close.click()
    expect(page.locator('[data-receiver-network-sensor]')).to_have_value('branch.01')
    page.locator('[data-receiver-network-sensor]').select_option('branch.02')
    page.locator('[data-receiver-network-health]').click()
    expect(dialog).to_contain_text('branch.02')
    dialog.locator('[data-receiver-inspector-events]').click()
    expect(page.locator('[data-receiver-sensor]')).to_have_value('branch.02')
    expect(page.locator('.honeypot-log-row')).to_have_count(1)
    expect(page.locator('.honeypot-log-sensor').last).to_have_text('branch.02')
    reset.click()
    expect(reset).to_be_disabled()
    for el, expected in zip((sensor,other,globe,hub), original):
        near(el,expected)
    sensor.click()
    dialog.locator('[data-receiver-manage]').click()
    card = page.locator('.meercata-sensor[data-sensor="branch.02"]')
    expect(cards).to_have_count(1)
    expect(card).to_be_in_viewport()
    expect(manager.locator('[data-meercata-pair-new]')).not_to_be_visible()
    expect(page).to_have_url(origin+'/honeypot.html#sensors-title')
    manager.screenshot(path=shot/'manage.png')
    change = page.locator('[data-meercata-dialog]')
    card.locator('[data-meercata-action="delete"]').click()
    expect(change).to_contain_text('branch.02')
    expect(change.locator('[data-meercata-confirm-submit]')).to_be_disabled()
    change.locator('[data-meercata-confirmation]').fill('branch.01')
    expect(change.locator('[data-meercata-confirm-submit]')).to_be_disabled()
    page.keyboard.press('Escape')
    expect(manager).to_be_visible()
    close.click()
    expect(dialog).to_be_visible()
    expect(dialog.locator('[data-receiver-manage]')).to_be_focused()
    page.keyboard.press('Escape')
    gear.click()
    expect(dialog).not_to_be_visible()
    expect(cards).to_have_count(1)
    expect(card).to_be_visible()
    card.locator('[data-meercata-action="hostname"]').click()
    expect(change).to_contain_text('branch.02')
    change.locator('[data-meercata-hostname-input]').fill('branch02.example.test')
    # A background inventory refresh must leave the in-progress edit alone.
    page.evaluate("document.querySelector('[data-receiver-refresh]').click()")
    expect(page.locator('[data-receiver-refresh]')).to_be_enabled()
    expect(change.locator('[data-meercata-hostname-input]')).to_have_value('branch02.example.test')
    change.locator('[data-meercata-hostname-form] button[type=submit]').click()
    expect(card).to_contain_text('branch02.example.test')
    expect(manager.locator('[data-meercata-feedback]')).to_contain_text('saved')
    card.locator('[data-meercata-action="import"]').click()
    change.locator('[data-meercata-import-token]').fill('x'*43)
    page.keyboard.press('Escape')
    expect(change.locator('[data-meercata-import-token]')).to_have_value('')
    close.click()
    expect(gear).to_be_focused()
    expect(cards).to_have_count(0)
    near(sensor,original[0])
    gear.press('Enter')
    card.locator('[data-meercata-action="reveal"]').click()
    token=change.locator('[data-meercata-token]')
    expect(token).to_be_visible()
    assert len(token.input_value())==43
    change.locator('[data-meercata-close]').click()
    expect(token).to_have_value('')
    page.keyboard.press('Escape')
    expect(manager).not_to_be_visible()

    def changed_interface(route):
        response=route.fetch()
        snapshot=response.json()
        for item in snapshot['sensors']:
            if item['id']=='branch.02':
                item['interface']='eth9'
        route.fulfill(response=response,json=snapshot)
    api=origin+'/api/admin/meercata'
    page.route(api,changed_interface)
    gear.click()
    expect(manager.locator('[data-meercata-message]')).to_contain_text('registration has changed')
    expect(cards).to_have_count(0)
    close.click()
    page.unroute(api,changed_interface)
    assert 'branch02.example.test' not in page.content()

    page.locator('[data-receiver-card-manage]').click()
    expect(cards).to_have_count(2)
    expect(card).to_contain_text('branch02.example.test')
    close.click()
    expect(page.locator('[data-receiver-card-manage]')).to_be_focused()
    page.locator('.honeypot-connection').screenshot(path=shot/'collection.png')
    page.locator('a[href="/maintenance.html#meercata-api"]').click()
    expect(card).to_contain_text('branch02.example.test')
    expect(page.locator('.meercata-sensor')).to_have_count(2)
    page.goto(origin+'/maintenance.html#meercata-sensor-branch.02')
    expect(card).to_be_focused()
    page.goto(origin+'/honeypot.html#sensors-title')
    expect(sensor).to_be_visible()
    page.set_viewport_size({'width':390,'height':850})
    plus.tap()
    expect(scale).to_have_text('125%')
    frame(page)
    assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    actual.tap()
    expect(scale).to_have_text('100%')
    panel.scroll_into_view_if_needed()
    frame(page)
    before = position(globe)
    x,y = center(globe.locator('.endpoint-symbol'))
    cdp = page.context.new_cdp_session(page)
    def touch(kind, points):
        cdp.send('Input.dispatchTouchEvent',{'type':kind,'touchPoints':points})
    touch('touchStart',[dict(x=x,y=y)])
    for i in range(1,7):
        touch('touchMove',[dict(x=x+8*i,y=y+3*i)])
    touch('touchEnd',[])
    frame(page)
    near(globe,(before[0]+48,before[1]+18))
    expect(page.locator('dialog[open]')).to_have_count(0)
    panel.screenshot(path=shot/'touch.png')
    globe.tap()
    expect(page.locator('[data-receiver-network-dialog]')).to_be_visible()
    page.keyboard.press('Escape')
    reset.click()
    expect(reset).to_be_disabled()
    near(globe,before)
    gear.tap()
    expect(card).to_be_visible()
    expect(dialog).not_to_be_visible()
    assert manager.evaluate("el=>el.scrollWidth<=el.clientWidth && el.querySelector('.intel-dialog__body').scrollWidth<=el.clientWidth")
    manager.screenshot(path=shot/'manage-mobile.png')
    card.locator('[data-meercata-action="pair"]').tap()
    pairing = page.locator('[data-meercata-pair-dialog]')
    expect(pairing).to_contain_text('branch.02')
    expect(pairing.locator('[data-meercata-pair-interface]')).to_have_value('wlan0')
    pairing.locator('[data-meercata-pair-token]').fill('y'*43)
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")
    expect(page.locator('dialog[open]')).to_have_count(0)
    expect(pairing.locator('[data-meercata-pair-token]')).to_have_value('')
    expect(cards).to_have_count(0)

    # The largest supported inventory should be navigable without changing
    # positions or persisting sensor IDs in browser storage.
    page.set_viewport_size({'width':1440,'height':950})
    for i in range(3,33):
        receiver_state.provision(f'branch.{i:02}', 'eth1', secrets.token_urlsafe(32))
    page.reload()
    expect(panel.locator('[data-capture-sensor]')).to_have_count(32)
    locate = page.locator('[data-receiver-locate]')
    expect(locate).to_be_visible()
    last = page.locator('[data-capture-sensor="branch.32"]')
    panel.scroll_into_view_if_needed()
    fit.click()
    frame(page)
    expect(last).to_be_in_viewport()
    assert viewport.evaluate('el=>el.scrollHeight<=el.clientHeight+1')
    expect(panel.locator('.external-link')).to_have_count(32)
    assert len({int(position(button)[0]) for button in [other,sensor,last]}) >= 2
    panel.screenshot(path=shot/'fit-32.png')
    locate.select_option('branch.32')
    frame(page)
    expect(last).to_be_focused()
    expect(last).to_be_in_viewport()
    expect(scale).to_have_text('100%')
    connected(last)
    plus.click()
    frame(page)
    locate.select_option('branch.18')
    middle = page.locator('[data-capture-sensor="branch.18"]')
    expect(middle).to_be_in_viewport()
    expect(middle).to_be_focused()
    frame(page)
    connected(middle)
    panel.screenshot(path=shot/'locate-32.png')
    expand.click()
    middle.click()
    expect(dialog).to_contain_text('branch.18')
    dialog.locator('[data-receiver-inspector-events]').click()
    expect(expand).to_have_attribute('aria-expanded','false')
    expect(page.locator('[data-receiver-sensor]')).to_have_value('branch.18')
    page.reload()
    expect(sensor).to_be_visible()
    page.set_viewport_size({'width':320,'height':700})
    expect(locate).to_be_visible()
    fit.tap()
    frame(page)
    assert panel.evaluate("el=>el.scrollWidth<=el.clientWidth+1")
    panel.screenshot(path=shot/'mobile-fit.png')
    expect(last).to_be_in_viewport()
    assert int(scale.inner_text().strip('%')) >= 30
    locate.select_option('branch.02')
    expect(scale).to_have_text('100%')
    expect(sensor).to_be_in_viewport()
    gear.tap()
    expect(card).to_be_visible()
    assert manager.evaluate("el=>el.querySelector('.intel-dialog__body').scrollWidth<=el.clientWidth")
    close.click()
    page.locator('[data-receiver-card-manage]').tap()
    expect(cards).to_have_count(32)
    expect(manager.locator('[data-meercata-pair-new]')).to_be_disabled()
    assert manager.evaluate("el=>el.querySelector('.intel-dialog__body').scrollWidth<=el.clientWidth")
    page.context.clear_cookies()
    manager.locator('[data-meercata-refresh]').click()
    page.wait_for_url('**/login.html?**')
    expect(page.locator('dialog[open]')).to_have_count(0)
    expect(cards).to_have_count(0)
    expect(sensor).to_have_count(0)


def main():
    with tempfile.TemporaryDirectory() as directory:
        state=Path(directory)
        shot=Path(os.environ.get('CAPTURE_SCREENSHOTS',directory))
        shutil.copy2(ROOT/'catalog.js',state/'catalog.js')
        server=ThreadingHTTPServer(('127.0.0.1',0),lambda *a,**kw:Handler(*a,directory=str(ROOT),**kw))
        server.admin_auth=AdminAuth(state)
        password=secrets.token_urlsafe(24)
        server.admin_auth.set_password(password)
        session,_=server.admin_auth.login(password,'fixture')
        server.honeypot=HoneypotReceiver(state/'receiver')
        for i in (1,2):
            key=secrets.token_urlsafe(32)
            server.honeypot.provision(f'branch.0{i}','wlan0',key)
            raw,identity=envelope(event(i))
            server.honeypot.accept(raw,'Bearer '+key,identity)
        sample=dict(schema_version=1,available=True,interface='wlan0',sampled_ms=time.time_ns()//1_000_000,
                    epoch='b'*64,source='iface-stat',packets=1000,drops=0,warning=1,critical=5)
        server.honeypot.accept_capture(canonical(sample),'Bearer '+key)
        server.meercata_admin=MeercataManagement(server.honeypot,'api.example.test')
        server.meercata_admin.remember_token('Bearer '+key)
        server.integrations=IntegrationSettings(state)
        server.tool_links=ToolLinks(state)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        errors=[]
        writes=[]
        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path='/usr/bin/chromium',headless=True)
                context=browser.new_context(viewport={'width':1440,'height':950},has_touch=True)
                origin=f'http://127.0.0.1:{server.server_port}'
                context.add_cookies([dict(name='secops-admin-local',value=session,url=origin,httpOnly=True)])
                page=context.new_page()
                page.set_default_timeout(5000)
                page.on('pageerror',lambda e:errors.append(str(e)))
                page.on('request',lambda r:writes.append((r.url,r.post_data_json['action'])) if r.method=='POST' else None)
                try:
                    check(page,origin,shot,server.honeypot)
                    assert not errors, errors
                    assert writes==[(origin+'/api/admin/meercata',kind) for kind in ('hostname','reveal')], writes
                    print('Zoom, pan, expand, 32-sensor fit and location, touch, connectors, dragging, reset and sensor management passed.')
                finally:
                    if errors: print('Page errors',errors)
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__=='__main__':
    main()
