"""Real Chromium UI workflow. Run with Playwright installed."""
import os,sys,threading,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from playwright.sync_api import sync_playwright,expect
from sentinel.engine import Store
from sentinel.rules import BUILTINS
from sentinel.server import make_server

def main():
    s=Store(':memory:',BUILTINS); srv,_=make_server(s); t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
    try:
        with sync_playwright() as p:
            browser=p.chromium.launch(headless=True,executable_path=os.getenv('CHROMIUM_PATH') or None,args=['--no-sandbox']); page=browser.new_page(viewport={'width':1440,'height':1050},device_scale_factor=1,accept_downloads=True); errors=[]; page.on('pageerror',lambda e:errors.append(str(e))); page.goto(f'http://127.0.0.1:{srv.server_port}/'); expect(page.get_by_role('heading',name='Security overview')).to_be_visible(); page.get_by_role('button',name='Load synthetic demo').click(); expect(page.locator('.metric strong').first).to_have_text('216'); expect(page.locator('.metric strong').nth(1)).to_have_text('33');
            if os.getenv('CAPTURE_SCREENSHOTS'):
                page.screenshot(path='assets/screenshot-dark.png',full_page=True,animations='disabled'); page.locator('#theme').click(); page.screenshot(path='assets/screenshot-light.png',full_page=True,animations='disabled'); page.locator('#theme').click()
            page.get_by_role('button',name='Events',exact=True).click(); expect(page.get_by_role('heading',name='Event explorer')).to_be_visible();page.locator('#query').fill('Failed password');page.locator('#search').click();expect(page.get_by_role('heading',name='10 matching events')).to_be_visible();page.locator('[data-event]').first.click();expect(page.locator('#dialog')).to_be_visible();expect(page.get_by_text('Original payload')).to_be_visible();page.locator('#close-dialog').click()
            page.get_by_role('button',name='Detections',exact=True).click();expect(page.get_by_role('heading',name='33 alerts')).to_be_visible();page.locator('[data-alert]').first.click();page.locator('#a-status').select_option('investigating');page.locator('#a-note').fill('Synthetic case reviewed');page.locator('#save-alert').click();expect(page.locator('#dialog')).not_to_be_visible();page.locator('.alert-select').first.check();page.locator('#new-incident').click();page.locator('#i-title').fill('Synthetic incident');page.locator('#save-incident').click();expect(page.get_by_role('heading',name='Incident workspace')).to_be_visible();expect(page.get_by_text('#1 Synthetic incident')).to_be_visible();
            page.get_by_role('button',name='Rules',exact=True).click();page.locator('#add-rule').click();page.locator('#save-rule').click();expect(page.get_by_text('CUSTOM-001',exact=True)).to_be_visible();page.get_by_role('button',name='MITRE ATT&CK',exact=True).click();expect(page.get_by_role('heading',name='MITRE ATT&CK')).to_be_visible();page.get_by_role('button',name='Reports',exact=True).click();expect(page.get_by_role('heading',name='Reports')).to_be_visible();
            with page.expect_download() as dl: page.locator('#report-json').click()
            assert dl.value.suggested_filename=='sentinel-report.json'
            page.locator('#quick-import').click();page.locator('#files').set_input_files({'name':'test.json','mimeType':'application/json','buffer':b'{"EventID":4625,"Computer":"<img src=x onerror=alert(1)>"}'});page.locator('#do-import').click();expect(page.locator('#import-result')).to_contain_text('1 imported');page.locator('#close-dialog').click();page.get_by_role('button',name='Events',exact=True).click();page.locator('#clear').click();expect(page.get_by_text('<img src=x onerror=alert(1)>',exact=True)).to_be_visible();assert page.locator('img[src=x]').count()==0
            page.set_viewport_size({'width':390,'height':844});page.get_by_role('button',name='Overview',exact=True).click();expect(page.get_by_role('heading',name='Security overview')).to_be_visible();assert page.evaluate('document.documentElement.scrollWidth <= innerWidth');
            if os.getenv('CAPTURE_SCREENSHOTS'): page.screenshot(path='assets/screenshot-mobile.png',full_page=True,animations='disabled')
            assert not errors,errors; browser.close(); print('PASS: Chromium dashboard, import, hunt, evidence, triage, incident, rules, MITRE, export, escaping, mobile layout')
    finally: srv.shutdown();srv.server_close();t.join();s.db.close()
if __name__=='__main__':main()
