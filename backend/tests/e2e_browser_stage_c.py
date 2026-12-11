"""Manual browser E2E for schedules, saved queries, settings forms, rolling PCAP, ML card and host OS. Start `python run.py --demo --port 8123` first."""
import json, time
from playwright.sync_api import sync_playwright
errs=[]
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_page(viewport={'width':1440,'height':950})
    pg.on('pageerror',lambda e:errs.append('PAGEERR '+str(e)))
    pg.on('console',lambda m: m.type=='error' and 'ERR_NAME_NOT_RESOLVED' not in m.text and errs.append('CONSOLE '+m.text))
    pg.goto('http://127.0.0.1:8123/'); pg.wait_for_timeout(1200)
    pg.click('[data-login="Admin"]'); pg.wait_for_timeout(35000)
    api=lambda path,method='GET': pg.evaluate("async([p,m])=>{const r=await fetch('/api'+p,{method:m,headers:{Authorization:'Bearer '+TOKEN}});return r.json()}",[path,method])
    # time range
    pg.evaluate("location.hash='overview'"); pg.wait_for_timeout(2200); pg.click('[data-rng="1 h"]'); pg.wait_for_timeout(2500)
    print('range note:',pg.inner_text('#m .card:has(#chart) .sub').strip()[:70])
    # saved queries
    pg.evaluate("location.hash='hunt'"); pg.wait_for_timeout(2500)
    pg.fill('#hq','T1071'); pg.wait_for_timeout(400); pg.click('[data-sq]'); pg.wait_for_timeout(2500)
    print('saved queries (api):',[q['name'] for q in api('/queries')])
    pg.screenshot(path='/home/claude/s3_hunt.png')
    pg.click('[data-dq]'); pg.wait_for_timeout(2500); print('after delete:',len(api('/queries')))
    # schedules + reports
    pg.evaluate("location.hash='reports'"); pg.wait_for_timeout(2500)
    pg.click('[data-sch="1"]'); pg.wait_for_timeout(600); pg.click('[data-mk]'); pg.wait_for_timeout(2500)
    print('schedules (api):',[(s['name'],s['frequency']) for s in api('/schedules')])
    pg.click('[data-run]'); pg.wait_for_timeout(3500)
    print('report files (api):',[(f['name'],f['size']) for f in api('/reports/files')])
    with pg.expect_download() as d: pg.click('[data-rf]')
    print('pdf download:',d.value.suggested_filename)
    pg.screenshot(path='/home/claude/s3_reports.png')
    # settings: detection thresholds + detectors
    pg.evaluate("location.hash='config'"); pg.wait_for_timeout(1500)
    pg.click('[data-st="Detection"]'); pg.wait_for_timeout(800)
    print('detectors listed:',pg.locator('[data-det]').count())
    inp=pg.locator('input[data-k="scan_ports"]'); inp.fill('55'); inp.press('Tab'); pg.wait_for_timeout(1200)
    print('scan_ports (api):',api('/settings')['thresholds']['scan_ports'])
    pg.screenshot(path='/home/claude/s3_detection.png')
    # settings: network (rolling pcap)
    pg.click('[data-st="Network"]'); pg.wait_for_timeout(800)
    pg.click('#w_r'); pg.fill('#w_h','10.0.0.0/8, 192.168.0.0/16'); pg.click('[data-save="net"]'); pg.wait_for_timeout(1500)
    s=api('/settings'); print('rolling (api):',s['rolling_pcap'],s['home_net'])
    pg.wait_for_timeout(4000)
    # notifications
    pg.click('[data-st="Notifications"]'); pg.wait_for_timeout(800)
    pg.fill('#n_s','http://127.0.0.1:9/nope'); pg.click('#n_snd'); pg.click('[data-save="notif"]'); pg.wait_for_timeout(1200)
    pg.click('[data-nt]'); pg.wait_for_timeout(1800); print('toasts:',[t.strip()[:60] for t in pg.locator('.toast').all_inner_texts()][-2:])
    pg.screenshot(path='/home/claude/s3_notif.png')
    # analytics ML + hosts OS
    pg.evaluate("location.hash='analytics'"); pg.wait_for_timeout(3000); pg.screenshot(path='/home/claude/s3_analytics.png',full_page=True)
    print('ml card:',pg.inner_text('#m').split('Classifier performance')[1][:110].replace('\n',' | '))
    pg.evaluate("location.hash='hosts'"); pg.wait_for_timeout(2800)
    print('hosts os:',[r.split('\t')[2] for r in pg.locator('tbody tr[data-h]').all_inner_texts()][:5])
    b.close()
print('ERRORS',errs)
