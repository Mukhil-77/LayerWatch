import calendar, io, time
import dpkt, pytest
from fastapi.testclient import TestClient
from conftest import feed
import fixtures as X
from app import frames as F, notify, scheduler
from app.main import create_app
from app.sources.pcap import read_pcap

utc = lambda y, mo, d, h=0, mi=0: calendar.timegm((y, mo, d, h, mi, 0))


def test_rolling_pcap_rotates_retains_and_never_stores_secrets(hub):
    hub.s.rolling_pcap, hub.s.rolling_max_mb, hub.s.rolling_keep = True, 1, 2
    big = F.tcp("10.0.0.23", "91.214.124.7", 5000, 443, "PA", bytes(1400))
    frames = [(X.T0 + i * 0.001, big) for i in range(2000)] + X.ftp_login()
    feed(hub, frames)
    hub.rolling.close()
    files = sorted((hub.data_dir / "pcaps").glob("rolling-*.pcap"))
    assert 1 <= len(files) <= 2                                           # 3 MB of traffic into 1 MB files, only the newest 2 kept
    total = sum(1 for f in files for _ in read_pcap(f))
    assert total > 100 and all(f.stat().st_size <= 1024 * 1024 + 2000 for f in files)
    assert b"hunter2" not in b"".join(f.read_bytes() for f in files)


def test_rolling_off_by_default(hub):
    feed(hub, X.port_scan(10))
    assert hub.rolling is None
    assert not list(hub.data_dir.glob("pcaps/rolling-*"))


def test_last_due_boundaries():
    wed = utc(2026, 12, 2, 10, 30)                                        # Wednesday
    assert scheduler.last_due("hourly", 0, wed) == utc(2026, 12, 2, 10)
    assert scheduler.last_due("daily", 7, wed) == utc(2026, 12, 2, 7)
    assert scheduler.last_due("daily", 12, wed) == utc(2026, 12, 1, 12)   # today's 12:00 has not happened yet
    assert scheduler.last_due("weekly", 8, wed) == utc(2026, 11, 30, 8)   # the Monday before
    assert scheduler.last_due("monthly", 6, wed) == utc(2026, 12, 1, 6)
    assert scheduler.last_due("monthly", 6, utc(2026, 12, 1, 5)) == utc(2026, 11, 1, 6)


class FakeSMTP:
    sent, log = [], []
    def __init__(self, host, port, timeout=0, **k): self.log.append(("connect", host, port))
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def starttls(self, context=None): self.log.append(("starttls",))
    def login(self, u, p): self.log.append(("login", u, p))
    def send_message(self, m): self.sent.append(m)


def test_email_uses_starttls_login_from_env_and_attaches(hub, monkeypatch):
    import smtplib
    FakeSMTP.sent, FakeSMTP.log = [], []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP); monkeypatch.setenv("LW_SMTP_PASS", "s3cret")
    hub.s.smtp_host, hub.s.smtp_user, hub.s.smtp_to = "mail.test", "bot", ["a@x.test"]
    assert notify.send_email(hub.s, "subj", "body", None, [("r.pdf", b"%PDF-1", "application/pdf")]) == 1
    assert ("starttls",) in FakeSMTP.log and ("login", "bot", "s3cret") in FakeSMTP.log
    m = FakeSMTP.sent[0]
    assert m["To"] == "a@x.test" and any(p.get_filename() == "r.pdf" for p in m.iter_attachments())
    hub.s.smtp_host = ""
    assert notify.send_email(hub.s, "s", "b") == 0                         # unconfigured: nothing sent


async def test_scheduler_runs_once_per_period_and_emails(hub, monkeypatch):
    import smtplib
    FakeSMTP.sent, FakeSMTP.log = [], []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    hub.s.smtp_host = "mail.test"
    feed(hub, X.port_scan(100)); hub.flush_store()
    sid = hub.store.add_schedule("Daily summary", 24, "daily", 7, ["boss@x.test"], "t")
    hub.store.update_schedule(sid, last_run=utc(2026, 12, 1, 8))           # ran yesterday
    now = utc(2026, 12, 2, 9)
    done = await scheduler.run_due(hub, now)
    assert len(done) == 1 and done[0]["emailed"] == 1
    f = hub.store.list_report_files()[0]
    assert (hub.data_dir / "reports" / f["name"]).read_bytes().startswith(b"%PDF") and f["size"] > 500
    assert await scheduler.run_due(hub, now + 600) == []                   # same period: no duplicate
    hub.store.update_schedule(sid, enabled=False, last_run=0)
    assert await scheduler.run_due(hub, now + 86400 * 2) == []              # disabled: skipped
    assert len(FakeSMTP.sent) == 1


def test_history_5m_and_rollups(hub):
    from collections import deque
    hub.series = deque({"pps": 100 + i} for i in range(300))
    h = hub.history("5m")
    assert len(h["points"]) == 60 and h["step_s"] == 5 and h["points"][-1]["pps"] > h["points"][0]["pps"]
    now_min = int(time.time() // 60)
    for k in range(1, 31):
        hub.store.add_rollup(now_min - k, 6000, 1, 2)                       # 6000 packets/min = 100 pps
    h = hub.history("1h")
    assert len(h["points"]) == 60 and h["step_s"] == 60
    assert sum(p["alerts"] for p in h["points"]) == 60 and max(p["pps"] for p in h["points"]) == 100
    assert len(hub.history("7d")["points"]) == 60


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(mode="demo", data_dir=tmp_path, start_source=False)) as c:
        yield c


def tok(c, role="admin"):
    return {"Authorization": "Bearer " + c.post("/api/auth/login", json={"username": role, "password": "demo"}).json()["token"]}


def test_saved_queries_persist_and_respect_ownership(client):
    A, N = tok(client, "analyst"), tok(client, "admin")
    qid = client.post("/api/queries", json={"name": "C2 beacons", "query": "T1071", "scope": "Alert"}, headers=A).json()["id"]
    assert client.get("/api/queries", headers=tok(client, "viewer")).json()[0]["name"] == "C2 beacons"
    assert client.post("/api/queries", json={"name": "x", "query": " "}, headers=A).status_code == 400
    assert client.post("/api/queries", json={"name": "x", "query": "y"}, headers=tok(client, "viewer")).status_code == 403
    other = client.post("/api/queries", json={"name": "mine", "query": "z"}, headers=N).json()["id"]
    assert client.delete(f"/api/queries/{other}", headers=A).status_code == 404       # not yours
    assert client.delete(f"/api/queries/{qid}", headers=A).status_code == 200
    assert client.delete(f"/api/queries/{other}", headers=N).status_code == 200


def test_schedule_api_run_now_and_download(client):
    A = tok(client, "analyst")
    for bad in ({"name": "x", "frequency": "yearly"}, {"name": "x", "hour": 30}, {"name": "x", "recipients": ["nope"]}):
        assert client.post("/api/schedules", json=bad, headers=A).status_code == 400
    sid = client.post("/api/schedules", json={"name": "Weekly", "range_hours": 168, "frequency": "weekly", "hour": 8}, headers=A).json()["id"]
    assert client.get("/api/schedules", headers=A).json()[0]["frequency"] == "weekly"
    r = client.post(f"/api/schedules/{sid}/run", headers=A).json()
    pdf = client.get(f"/api/reports/files/{r['file_id']}", headers=A)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert client.get("/api/reports/files", headers=A).json()[0]["name"] == r["name"]
    assert client.get("/api/reports/files/9999", headers=A).status_code == 404
    assert client.patch(f"/api/schedules/{sid}?enabled=false", headers=A).json()["enabled"] is False
    assert client.delete(f"/api/schedules/{sid}", headers=A).status_code == 200 and client.delete(f"/api/schedules/{sid}", headers=A).status_code == 404
    assert client.post(f"/api/schedules/{sid}/run", headers=tok(client, "viewer")).status_code == 403


def test_history_endpoint_and_host_os(client):
    A = tok(client, "viewer")
    assert client.get("/api/history?range=1h", headers=A).json()["points"].__len__() == 60
    assert client.get("/api/history?range=bogus", headers=A).status_code == 400
    h = client.app.state.hub
    feed(h, [(X.T0, F.tcp("10.0.0.41", "10.0.0.80", 4000, 80, "S", ttl=128))])
    assert next(x for x in client.get("/api/hosts", headers=A).json() if x["ip"] == "10.0.0.41")["os"] == "Windows"


def test_notify_test_endpoint_needs_admin_and_reports_delivery(client, monkeypatch):
    import httpx
    from app import notify
    assert client.post("/api/notify/test", headers=tok(client, "analyst")).status_code == 403
    assert client.post("/api/notify/test", headers=tok(client)).json() == {"delivered": 0}       # nothing configured
    calls = []
    real = notify.httpx.AsyncClient
    monkeypatch.setattr(notify.httpx, "AsyncClient", lambda **k: real(transport=httpx.MockTransport(lambda r: (calls.append(str(r.url)), httpx.Response(200))[1]), **{x: y for x, y in k.items() if x != "transport"}))
    A = tok(client)
    assert client.put("/api/settings", json={"slack_url": "http://slack.test/hook"}, headers=A).status_code == 200
    assert client.post("/api/notify/test", headers=A).json() == {"delivered": 1} and calls == ["http://slack.test/hook"]


def test_demo_story_fires_every_staged_detection(hub):
    """Regression guard for the viva demo: two simulator cycles must raise the whole staged story."""
    import hashlib
    from app.sources.simulator import Simulator
    from app.main import DEMO_INDICATORS
    for e in DEMO_INDICATORS:
        hub.intel.add(e, "demo-feed")
    sim = Simulator(seed=3)
    hub.ingest_frame(X.T0 - 1, F.tcp("10.0.0.14", "10.0.0.31", 4000, 445, "S"))     # background SMB seeds the lateral-movement baseline
    sim.plan_cycle(X.T0)
    sim.cycle = 1
    sim.plan_cycle(X.T0 + 150)
    import heapq
    while sim.heap:
        ts, _, buf = heapq.heappop(sim.heap)
        hub.ingest_frame(ts, buf)
    got = " | ".join(a["name"] for a in hub.alerts.values())
    for needle in ("SYN port scan", "SSH brute force", "SQL injection", "tunnelling", "Beaconing", "outbound transfer", "Cleartext credentials (FTP)",
                   "ARP spoofing", "Deprecated TLS", "blocklisted IP", "Blocklisted domain", "SYN flood", "PowerShell", "Rogue DHCP", "NXDOMAIN",
                   "VLAN hopping", "Teardrop", "JA3 blocklist", "DHCP starvation", "MAC flooding", "RDP relationship"):
        assert needle.lower() in got.lower(), f"{needle} missing from: {got}"
