"""Isolated browser, TLS receiver and real sender. Pass the Meercata source directory."""
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

from browser_meercata_management import (ROOT, AdminAuth, HoneypotReceiver, MeercataManagement,
    ThreadingHTTPServer, PortableSecOpsHandler, IntegrationSettings, ToolLinks, threading,
    sync_playwright, expect, secrets)

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from meercata import pairing
from meercata.paths import MeercataPaths


def main():
    with tempfile.TemporaryDirectory(prefix='meercata-pair-browser-') as tmp:
        state=Path(tmp)
        shutil.copy2(ROOT/'catalog.js',state/'catalog.js')
        paths=MeercataPaths.isolated(state/'sender')
        paths.monitor_delivery_token_dir.mkdir(parents=True)
        paths.config_dir.chmod(0o755)
        paths.monitor_delivery_token_dir.chmod(0o750)
        ca=paths.monitor_delivery_token_dir/'certificate.crt'
        private=state/'private.key'
        subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
            '-keyout',str(private),'-out',str(ca)],check=True,capture_output=True)
        ca.chmod(0o644)
        class Quiet(PortableSecOpsHandler):
            def log_message(self,*args): pass
            def request_scheme(self): return 'https'
            def is_same_origin_request(self):
                return self.headers.get('Origin')=='https://'+self.headers.get('Host')
        server=ThreadingHTTPServer(('127.0.0.1',0),lambda *a,**kw:Quiet(*a,directory=str(ROOT),**kw))
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca,private)
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        server.admin_auth=AdminAuth(state)
        password=secrets.token_urlsafe(24)
        server.admin_auth.set_password(password)
        session,_=server.admin_auth.login(password,'fixture')
        server.honeypot=HoneypotReceiver(state/'receiver')
        original=secrets.token_urlsafe(32)
        server.honeypot.provision('existing','eth1',original)
        server.meercata_admin=MeercataManagement(server.honeypot,'127.0.0.1',server.server_port)
        server.integrations=IntegrationSettings(state)
        server.tool_links=ToolLinks(state)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        url=f'https://127.0.0.1:{server.server_port}'
        paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth1"\n'
            f'[monitor_delivery]\nendpoint="{url}{pairing.INGEST}"\nca_file="{ca}"\n')
        paths.controller_config_file.chmod(0o644)
        paths.monitor_delivery_token_file.write_text(original+'\n')
        paths.monitor_delivery_token_file.chmod(0o640)
        try:
            with sync_playwright() as pw, ThreadPoolExecutor(max_workers=1) as worker:
                browser=pw.chromium.launch(executable_path='/usr/bin/chromium',headless=True)
                context=browser.new_context(ignore_https_errors=True,viewport={'width':1280,'height':900})
                context.add_cookies([{'name':'__Host-secops-admin','value':session,'url':url+'/',
                                      'secure':True,'httpOnly':True,'sameSite':'Strict'}])
                page=context.new_page()
                errors=[]
                page.on('pageerror',lambda err:errors.append(type(err).__name__))
                page.goto(url+'/maintenance.html#meercata-api')
                by=lambda suffix:page.locator('[data-meercata-'+suffix+']')
                expect(by('summary')).to_contain_text('1 enabled')
                for name in ['existing','branch']:
                    output=StringIO()
                    old=paths.monitor_delivery_token_file.read_bytes()
                    task=worker.submit(pairing._pair,paths,'generate',StringIO(name+'\ny\n'),output)
                    try:
                        for _ in range(60):
                            if task.done(): task.result()
                            if 'Waiting up to' in output.getvalue():break
                            time.sleep(.05)
                        token=next(line for line in output.getvalue().splitlines() if pairing.KEY.fullmatch(line))
                        if name=='existing':
                            page.locator('[data-sensor="existing"] [data-meercata-action="pair"]').click()
                        else:
                            page.set_viewport_size({'width':390,'height':860})
                            by('pair-new').click()
                            by('pair-interface').fill('eth1')
                        by('pair-sensor').fill(name)
                        by('pair-token').fill(token)
                        expect(by('pair-activate')).to_be_disabled()
                        by('pair-test').click()
                        expect(by('pair-result')).to_contain_text('Connected',timeout=9000)
                        expect(by('pair-activate')).to_be_enabled()
                        assert not server.honeypot.database.exists()
                        assert paths.monitor_delivery_token_file.read_bytes()==old
                        if name=='existing':assert server.honeypot.authenticate('Bearer '+original)[0]==name
                        assert token not in page.content()
                        assert page.evaluate("document.querySelector('[data-meercata-pair-dialog]').scrollWidth <= document.querySelector('[data-meercata-pair-dialog]').clientWidth")
                        if len(sys.argv)>2:
                            by('pair-dialog').screenshot(path=str(Path(sys.argv[2])/f'pair-{name}.png'),mask=[by('pair-token')])
                        by('pair-activate').click()
                        expect(by('pair-dialog')).not_to_be_visible()
                        expect(by('pair-token')).to_have_value('')
                        assert task.result(timeout=10)==0
                        assert paths.monitor_delivery_token_file.read_text().strip()==token
                        assert pairing._pair(paths,'test',StringIO(),StringIO())==0
                        assert not server.honeypot.database.exists() and not paths.state_dir.exists()
                        print(name,'verified, activated and rechecked with no event or queue writes')
                    finally:
                        if not task.done():
                            server.shutdown()
                            server.server_close()
                assert not errors
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__=='__main__':
    main()
