"""Manual browser E2E (Playwright, not collected by pytest): start `python run.py --demo --port 8123` first, then `python tests/e2e_browser.py`.
Drives the real UI: roles, real loopback capture started from the Capture page, display filter, packet detail, alerts."""
import socket, threading, time
from playwright.sync_api import sync_playwright
errs=[]
def loopback_traffic():
    srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen()
    def serve():
        c,_=srv.accept(); c.recv(300); c.sendall(b'HTTP/1.1 200 OK\r\n\r\nhi'); c.close()
    threading.Thread(target=serve,daemon=True).start()
    cl=socket.create_connection(('127.0.0.1',srv.getsockname()[1]))
    cl.sendall(b"GET /real?id=1 UNION SELECT 1 HTTP/1.1\r\nHost: t\r\nUser-Agent: sqlmap/1\r\n\r\n"); cl.recv(100); cl.close()
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_page(viewport={'width':1440,'height':900})
    pg.on('pageerror',lambda e:errs.append('PAGEERR '+str(e)))
    pg.on('console',lambda m: m.type=='error' and 'ERR_NAME_NOT_RESOLVED' not in m.text and errs.append('CONSOLE '+m.text))
    pg.goto('http://127.0.0.1:8123/'); pg.wait_for_timeout(1200)
    pg.click('[data-login="Viewer"]'); pg.wait_for_timeout(1000)
    pg.evaluate("location.hash='rules'"); pg.wait_for_timeout(2500)
    pg.click('button[data-rt]'); pg.wait_for_timeout(500)
    print('viewer toggle ->', pg.inner_text('.toast').strip()[:60])
    pg.click('[data-so2]'); pg.wait_for_timeout(500)
    pg.click('[data-login="Admin"]'); pg.wait_for_timeout(30000)
    for r in ['overview','analytics','hosts','sensors','reports','hunt','flows']:
        pg.evaluate(f"location.hash='{r}'"); pg.wait_for_timeout(2600); pg.screenshot(path=f'/home/claude/live2_{r}.png')
    pg.evaluate("location.hash='capture'"); pg.wait_for_timeout(1500)
    pg.select_option('#ifsel','lo'); pg.click('[data-live]'); pg.wait_for_timeout(3500)
    loopback_traffic(); pg.wait_for_timeout(2500)
    print('capture header:',pg.inner_text('.ph p'))
    pg.fill('#pf','http'); pg.wait_for_timeout(500)
    print('http rows:',[r.replace('\t',' ') for r in pg.locator('#pb tr').all_inner_texts()][:3])
    pg.fill('#pf','ip.addr==127.0.0.1 && tcp.port>1'); pg.press('#pf','Enter'); pg.wait_for_timeout(1200)
    pg.locator('#pb tr').first.click(); pg.wait_for_timeout(1000)
    print('tree:',pg.inner_text('#tr')[:140].replace('\n',' | '))
    pg.screenshot(path='/home/claude/live2_capture.png')
    pg.evaluate("location.hash='alerts'"); pg.wait_for_timeout(2500)
    print('real alerts from loopback:',[r.split('\t')[1] for r in pg.locator('tbody tr[data-a]').all_inner_texts() if '127.0.0.1' in r][:3])
    b.close()
print('ERRORS',errs)
