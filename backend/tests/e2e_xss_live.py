"""Live-mode XSS check. Start `python run.py --demo --port 8125`, then run this. Every JSON string returned by the API is replaced
with an HTML/script payload in the browser, then every page, tab and drawer is exercised. Nothing may execute."""
import json, sys
from playwright.sync_api import sync_playwright
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8125"
EVIL = '<img src=x onerror="window.__x=(window.__x||0)+1">'
def deep(v):
    if isinstance(v, str): return EVIL
    if isinstance(v, list): return [deep(x) for x in v]
    if isinstance(v, dict): return {k: deep(x) for k, x in v.items()}
    return v
def strip_csp(route):
    """Serve the page WITHOUT the CSP header so this test proves the escaping itself, not the browser policy."""
    r = route.fetch(); h = {k: v for k, v in r.headers.items() if k.lower() != "content-security-policy"}
    route.fulfill(response=r, headers=h)


def handler(route):
    u = route.request.url
    if any(x in u for x in ("/auth/login", "/health")) or route.request.method != "GET":
        return route.continue_()
    r = route.fetch()
    if "json" in (r.headers.get("content-type") or ""):
        try: return route.fulfill(response=r, body=json.dumps(deep(r.json())))
        except Exception: pass
    route.fulfill(response=r)
errs = []
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1400, "height": 900}); dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss())); pg.on("pageerror", lambda e: errs.append(str(e)[:90]))
    pg.route(BASE + "/", strip_csp)
    pg.goto(BASE + "/"); pg.wait_for_timeout(1200); pg.click('[data-login="Admin"]'); pg.wait_for_timeout(15000)
    pg.route("**/api/**", handler); pg.evaluate("window.__x=0")
    for r in ["overview", "capture", "flows", "sensors", "alerts", "hunt", "analytics", "hosts", "pcaps", "rules", "reports", "config"]:
        pg.evaluate(f"location.hash='{r}'"); pg.wait_for_timeout(3200)
        if r == "config":
            for tab in ["Account", "Detection", "Network", "Notifications", "Users"]:
                pg.click(f'[data-st="{tab}"]'); pg.wait_for_timeout(700)
    pg.evaluate("location.hash='alerts'"); pg.wait_for_timeout(3000)
    if pg.locator("tbody tr[data-a]").count(): pg.click("tbody tr[data-a]"); pg.wait_for_timeout(1500); pg.keyboard.press("Escape")
    pg.evaluate("location.hash='reports'"); pg.wait_for_timeout(2500); pg.click('[data-sch="1"]'); pg.wait_for_timeout(500); pg.keyboard.press("Escape")
    fired = pg.evaluate("window.__x||0")
    print(f"hostile API data -> scripts executed: {fired}; dialogs: {len(dialogs)}; page errors (rendering only): {len(errs)}")
    assert fired == 0 and not dialogs, "XSS in live mode"
    b.close()
print("live XSS check passed")
