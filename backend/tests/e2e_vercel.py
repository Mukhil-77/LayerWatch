"""Browser E2E of the Vercel edition. Build and serve it first:
    python deploy/make_vercel.py && python deploy/vercel_local.py vercel 8130
then:  python tests/e2e_vercel.py [http://127.0.0.1:8130]"""
import pathlib, random, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1])); sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from playwright.sync_api import sync_playwright
from app import frames as F
import fixtures as X
BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8130"
EVIL = "<img src=x onerror=window.__x=1>"
r = random.Random(3)
fr = (X.port_scan() + X.brute(22) + X.dns_tunnel() + X.web("/i.php?id=1' UNION SELECT NULL--") + X.ftp_login() + X.syn_flood(1500) + X.arp_spoof()
      + [(X.T0 + 40 + i * .5, F.dns_query("10.0.0.41", "8.8.4.4", "".join(r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(30)) + f".{EVIL}.ex", 16)) for i in range(25)])
tmp = pathlib.Path(tempfile.mkdtemp()); (tmp / "attack story.pcap").write_bytes(F.pcap_bytes(sorted(fr, key=lambda x: x[0])))
(tmp / "huge.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * (5 * 1024 * 1024))
errs, csp = [], []
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={"width": 1440, "height": 900}); dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss())); pg.on("pageerror", lambda e: errs.append(str(e)[:100]))
    pg.on("console", lambda m: csp.append(m.text) if ("Content Security" in m.text or "Refused to" in m.text) else None)
    pg.goto(BASE + "/"); pg.wait_for_timeout(1500)
    print("login screen:", pg.inner_text("#lgn h1"))
    pg.click('[data-login="Analyst"]'); pg.wait_for_timeout(1200)
    print("empty state banner:", "No capture analysed yet" in pg.inner_text("#m"), "| header button visible:", pg.is_visible("#anb"))
    with pg.expect_file_chooser() as fc: pg.click("#anb")
    fc.value.set_files(str(tmp / "huge.pcap")); pg.wait_for_timeout(800)
    print("oversize upload ->", [t.strip()[:70] for t in pg.locator(".toast").all_inner_texts()][-1])
    with pg.expect_file_chooser() as fc: pg.click("#anb")
    fc.value.set_files(str(tmp / "attack story.pcap")); 
    for _ in range(60):                                   # poll with evaluate(): wait_for_function() needs eval, which the CSP forbids
        if pg.evaluate("SLS.res!==null"): break
        pg.wait_for_timeout(500)
    pg.wait_for_timeout(1500)
    res = pg.evaluate("({n:SLS.res.packets,a:SLS.res.alerts.map(a=>a.name)})")
    print("analysed", res["n"], "packets ->", sorted(set(res["a"]))[:8])
    pg.evaluate("location.hash='overview'"); pg.wait_for_timeout(1200)
    print("overview KPI open alerts:", pg.inner_text("#k3"), "| chart subtitle:", pg.inner_text("#m .card:has(#chart) .sub").strip()[:48])
    pg.evaluate("location.hash='alerts'"); pg.wait_for_timeout(1200)
    n = pg.locator("tbody tr[data-a]").count(); print("alert rows:", n)
    pg.locator("tbody tr[data-a]").first.click(); pg.wait_for_timeout(900)
    print("drawer evidence rows:", pg.locator("#dr .kvp span").count() > 6, "| download-pcap button present:", pg.locator('#dr [data-dl^="pcap:"]').count())
    pg.keyboard.press("Escape")
    with pg.expect_download() as d: pg.click('[data-dl="csv"]')
    print("csv export:", d.value.suggested_filename)
    pg.click('[data-s="crit"]') if pg.locator('[data-s="crit"]').count() else None
    pg.evaluate("location.hash='hosts'"); pg.wait_for_timeout(1200); print("hosts listed:", pg.locator("tbody tr[data-h]").count())
    pg.evaluate("location.hash='flows'"); pg.wait_for_timeout(1000); print("flows listed:", pg.locator("#fb tr").count())
    pg.evaluate("location.hash='capture'"); pg.wait_for_timeout(1200)
    print("packet rows:", pg.locator("#pb tr").count()); pg.locator("#pb tr").first.click(); pg.wait_for_timeout(900)
    print("packet tree/hex loaded:", len(pg.inner_text("#tr")) > 20, len(pg.inner_text("#hx")) > 20)
    pg.fill("#pf", "ip.addr==185.220.101.4 && tcp.port>0"); pg.press("#pf", "Enter"); pg.wait_for_timeout(800)
    nf = pg.locator("#pb tr").count(); print("display filter rows:", nf); assert nf > 0
    pg.fill("#pf", "ip.addr==9.9.9.9"); pg.press("#pf", "Enter"); pg.wait_for_timeout(600); print("non-matching filter rows:", pg.locator("#pb tr").count()); pg.fill("#pf", ""); pg.press("#pf", "Enter")
    pg.click("[data-fs]"); pg.wait_for_timeout(700); pg.keyboard.press("Escape")
    pg.evaluate("location.hash='hunt'"); pg.wait_for_timeout(1000); pg.fill("#hq", "T1190"); pg.wait_for_timeout(1200); print("hunt T1190 rows:", pg.locator("tbody tr").count())
    pg.click("[data-sq]"); pg.wait_for_timeout(800); print("saved query chips:", pg.locator("[data-dq]").count())
    pg.evaluate("location.hash='analytics'"); pg.wait_for_timeout(1500)
    print("analytics: map arcs", pg.locator(".arc").count(), "| sankey+heatmap present:", pg.locator(".hm i").count() > 100)
    # tuning re-runs the analysis
    before = pg.evaluate("SLS.res.alerts.some(a=>/port scan/i.test(a.name))")
    pg.evaluate("location.hash='config'"); pg.wait_for_timeout(800); pg.click('[data-st="Detection"]'); pg.wait_for_timeout(500)
    inp = pg.locator('input[data-k="scan_ports"]'); inp.fill("5000"); inp.press("Tab"); pg.wait_for_timeout(3000)
    after = pg.evaluate("SLS.res.alerts.some(a=>/port scan/i.test(a.name))")
    print("port-scan alert before/after raising scan_ports to 5000:", before, "->", after)
    pg.click('[data-st="Network"]'); pg.wait_for_timeout(400); print("network tab (serverless):", "Save and re-analyse" in pg.inner_text("#m"))
    pg.click('[data-st="Notifications"]'); pg.wait_for_timeout(400); print("notifications note:", "needs the full sensor backend" in pg.inner_text("#m"))
    for r_ in ["sensors", "rules", "pcaps", "reports"]:
        pg.evaluate(f"location.hash='{r_}'"); pg.wait_for_timeout(900)
    fired = pg.evaluate("window.__x||0")
    print(f"XSS payload (hostile DNS name + filename) executed: {fired}; dialogs: {len(dialogs)}; CSP violations: {csp}; page errors: {errs}")
    assert fired == 0 and not dialogs and not csp and not errs
    b.close()
print("vercel e2e passed")
