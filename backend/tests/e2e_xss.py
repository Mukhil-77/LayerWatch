"""Browser XSS check (Playwright). Injects hostile strings into every data array the UI renders and asserts nothing executes.
Run:  python tests/e2e_xss.py   (opens frontend/index.html as a plain file, i.e. the same render code the live UI uses)"""
import pathlib
from playwright.sync_api import sync_playwright
HTML = pathlib.Path(__file__).resolve().parents[2] / "frontend" / "index.html"
EVIL = '<img src=x onerror="window.__x=(window.__x||0)+1">'
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1400, "height": 900}); dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    pg.goto(HTML.as_uri()); pg.wait_for_timeout(600); pg.click('[data-login="Admin"]'); pg.wait_for_timeout(400)
    pg.evaluate("""(EVIL)=>{
      A.length=0; A.push(['crit',EVIL,EVIL,EVIL,EVIL,5,EVIL,EVIL,EVIL]); A[0].id='x';
      F.length=0; F.push({f:[EVIL,EVIL,EVIL,EVIL],p:1,b:1,d:1,r:50});
      H.length=0; H.push([EVIL,EVIL,EVIL,EVIL,50,EVIL,EVIL]);
      Q.length=0; Q.push([EVIL,EVIL,EVIL,EVIL,EVIL,EVIL]);
      R.length=0; R.push([1,EVIL,EVIL,'high',EVIL,1,3]);
      PC=[{name:EVIL,size:5,modified:1}]; LIVE_BACKUP=LIVE;
      pk.length=0; pk.push([1,'TCP',EVIL,EVIL,60,EVIL,0,1,EVIL,EVIL]);
    }""", EVIL)
    for r in ["overview", "alerts", "flows", "hosts", "hunt", "rules", "pcaps", "capture", "analytics", "reports", "sensors", "config"]:
        pg.evaluate(f"location.hash='{r}'"); pg.wait_for_timeout(350)
    pg.evaluate("location.hash='alerts'"); pg.wait_for_timeout(300); pg.click("tbody tr[data-a]"); pg.wait_for_timeout(500)      # drawer
    pg.keyboard.press("Escape"); pg.wait_for_timeout(300)
    pg.evaluate("location.hash='capture'"); pg.wait_for_timeout(300); pg.click("#pb tr"); pg.click("[data-fs]"); pg.wait_for_timeout(500)   # follow stream
    fired = pg.evaluate("window.__x||0")
    shown = pg.evaluate("document.body.innerText.includes('<img src=x')")
    print(f"scripts executed: {fired}; dialogs: {len(dialogs)}; hostile text displayed as plain text: {shown}")
    assert fired == 0 and not dialogs, "XSS: injected markup executed"
    b.close()
print("XSS check passed")
