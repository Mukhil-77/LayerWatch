"""Regression tests for the security/robustness audit: each test pins a real bug that was found and fixed."""
import random, time
import dpkt, pytest
from fastapi.testclient import TestClient
from conftest import by_name, feed
import fixtures as X
from app import frames as F
from app.detect.base import Detector
from app.main import create_app
from app.parse import parse_frame
from app.schemas import Finding, clean
from app.store import Store


def test_zero_length_dhcp_option_does_not_crash(hub):
    """Bug: a crafted DHCP option 53 with no data raised IndexError and could stop live capture."""
    d = dpkt.dhcp.DHCP(op=1, xid=1, chaddr=b"\x02" * 6 + b"\x00" * 10, opts=((53, b""), (255, b"")))
    frame = F.udp("0.0.0.0", "255.255.255.255", 68, 67, bytes(d))
    assert parse_frame(frame, 1.0, 1) is not None
    hub.ingest_frame(1.0, frame)
    hub.ingest_frame(2.0, F.tcp("10.0.0.5", "10.0.0.80", 1, 80, "S"))            # the pipeline keeps working afterwards
    assert hub.total_packets == 2 and not hub.errors


def test_fuzzed_frames_never_raise_or_stop_ingest(hub):
    seeds = [F.tcp("10.0.0.5", "10.0.0.80", 4444, 80, "PA", F.http_get("/a?id=1' or 1=1--")), F.dns_query("10.0.0.41", "8.8.8.8", "a.b.example.com", 16),
             F.arp(2, "10.0.0.1", "10.0.0.9"), F.dhcp(2, b"\x02" * 6), F.vlan_double("10.0.0.9", "10.0.0.1"), F.ip_fragment("1.1.1.1", "10.0.0.2", 5, 24, 32),
             F.tcp("10.0.0.5", "1.2.3.4", 4, 443, "PA", F.tls_client_hello("x.example", 0x0301, ciphers=(0x0A0A, 0x1301), groups=(29,), formats=(0,)))]
    r = random.Random(99)
    for i in range(15000):
        s = bytearray(r.choice(seeds)); m = r.random()
        if m < .3: buf = bytes(r.getrandbits(8) for _ in range(r.randrange(0, 150)))
        elif m < .55: buf = bytes(s[:r.randrange(0, len(s) + 1)])
        else:
            for _ in range(r.randrange(1, 8)): s[r.randrange(len(s))] = r.getrandbits(8)
            buf = bytes(s)
        hub.ingest_frame(1.7e9 + i * 0.001, buf)                                     # must never raise
    assert hub.total_packets > 3000 and not hub.errors


def test_attacker_controlled_cardinality_is_bounded(hub, monkeypatch):
    """Bug: detector tables and the host inventory grew without limit (1.2 GB after 400k hostile packets)."""
    monkeypatch.setattr(Detector, "MAX_KEYS", 400)
    r = random.Random(1)
    ip = lambda: ".".join(str(r.randrange(1, 255)) for _ in range(4))
    for i in range(13000):
        m = i % 4
        if m == 0:
            b = F.tcp(ip(), ip(), 1024 + i % 60000, 1 + i % 60000, "S")
        elif m == 1:
            b = F.dns_query(f"10.0.{i % 250}.{i % 200 + 1}", "8.8.8.8", f"{i}x{r.random()}.example.com", 16)
        elif m == 2:
            b = F.arp(1, f"10.0.{i % 250}.{i % 200 + 1}", f"10.1.{i % 250}.1", smac=bytes([2, 0, 0, 0, i >> 8 & 255, i & 255]))
        else:
            b = F.tcp(f"10.9.{i % 250}.{i % 200 + 1}", f"10.8.{i % 250}.{i % 200 + 1}", 4000, 445, "S")
        hub.ingest_frame(1.7e9 + i * 0.002, b)
    hub._trim()
    for d in hub.detectors:
        for name in d.bounded:
            assert len(getattr(d, name)) <= 400, f"{type(d).__name__}.{name} = {len(getattr(d, name))}"
    assert len(hub.hosts) <= 20000 and len(hub.alert_index) <= len(hub.alerts) + 20000


def test_scan_cannot_flood_host_inventory(hub):
    feed(hub, [(X.T0 + i * 0.001, F.tcp("185.220.101.4", f"10.{i // 250 % 250}.{i % 250}.{i % 200 + 1}", 4000, 445, "S")) for i in range(9000)])
    assert len(hub.hosts) <= 5001


def test_alert_storm_is_rate_limited_and_summarised(hub):
    feed(hub, [(X.T0 + i * 0.01, F.tcp(f"240.{i // 250}.{i % 250}.1", "10.0.0.5", 4000, 80, "S")) for i in range(300)])      # 300 distinct bogon sources in 3 s
    assert sum(1 for a in hub.alerts.values() if a["detector"] == "Bogon source") == 50 and hub.storm_dropped["Bogon source"] == 250
    storm = by_name(hub, "Alert storm")
    assert len(storm) == 1 and storm[0]["evidence"]["detector"] == "Bogon source"


def test_alert_text_is_sanitised_server_side(hub):
    """Bug: stored XSS. A hostile DNS label reached alert.dst and the dashboard rendered it as HTML."""
    evil = "<svg/onload=alert(1)>"
    r = random.Random(1)
    feed(hub, [(X.T0 + i * .5, F.dns_query("10.0.0.41", "8.8.4.4", "".join(r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(30)) + "." + evil + ".ex", 16)) for i in range(28)])
    a = by_name(hub, "tunnelling")[0]
    def strings(v):
        return [v] if isinstance(v, str) else [t for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else []) for t in strings(x)]
    texts = strings(a["dst"]) + strings(a["name"]) + strings(a["evidence"])
    assert texts and not any(c in t for t in texts for c in "<>\"'&`") and "svg" in a["dst"]      # readable, but inert
    assert clean("a\x00b\nc<\"'`&>") == "a?b?c\u2039\u2033\u2032\u2032\uff06\u203a" and len(clean("x" * 999)) == 200
    f = Finding(detector="d", name="<b>n</b>", severity="low", mitre="", src="<i>", dst="'x'", ts=1.0, evidence={"k": "<script>", "n": ["<a>"]})
    assert "<" not in f.name + f.src + f.dst + str(f.evidence)


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(mode="demo", data_dir=tmp_path, start_source=False)) as c:
        yield c


def tok(c, role="admin"):
    return {"Authorization": "Bearer " + c.post("/api/auth/login", json={"username": role, "password": "demo"}).json()["token"]}


def test_csv_neutralises_formulas_in_every_text_column(client):
    h = client.app.state.hub
    h.finding(Finding(detector="x", name="=1+1", severity="low", mitre="", src="@SUM(A1)", dst="-2+3", ts=time.time()))
    rows = client.get("/api/alerts/export", headers=tok(client)).text.splitlines()[1]
    assert "'=1+1" in rows and "'@SUM(A1)" in rows and "'-2+3" in rows


def test_login_does_equal_work_for_unknown_users(client, monkeypatch):
    import app.main as m
    calls = []
    real = m.check_pw
    monkeypatch.setattr(m, "check_pw", lambda pw, stored: (calls.append(1), real(pw, stored))[1])
    client.post("/api/auth/login", json={"username": "nobody", "password": "x"})
    unknown = len(calls); calls.clear()
    client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert unknown == len(calls) == 1 or unknown == 2 and len(calls) == 1      # unknown user still pays for one PBKDF2 check


def test_webhook_urls_must_be_http(client):
    A = tok(client)
    for bad in ("javascript:alert(1)", "file:///etc/passwd", "gopher://x"):
        assert client.put("/api/settings", json={"slack_url": bad}, headers=A).status_code == 400
    assert client.put("/api/settings", json={"slack_url": "https://hooks.example/x"}, headers=A).status_code == 200


def test_rule_import_skips_bad_rules_instead_of_failing(client):
    A = tok(client)
    text = ('alert tcp any any -> any 80 (msg:"bad hex"; content:"|zz|"; sid:5001;)\n'
            'alert tcp any any -> any 80 (msg:"bad re"; pcre:"/(/"; sid:5002;)\n'
            f'alert tcp any any -> any 80 (msg:"long"; pcre:"/{"a" * 400}/"; sid:5003;)\n'
            'alert tcp any any -> any 80 (msg:"ok"; content:"abc"; sid:5004;)')
    r = client.post("/api/rules/import", content=text, headers=A)
    assert r.status_code == 200 and r.json()["added"] == 1 and r.json()["skipped"] == 3


def test_alert_retention_prunes_old_rows_and_caps_table(tmp_path):
    s = Store(tmp_path / "r.db")
    mk = lambda i, last: dict(id=f"A{i}", ts=last, last=last, severity="low", name="n", detector="d", source="s", src="1.1.1.1", dst="", mitre="", count=1,
                              status="New", score=10, confidence=1, community_id="", assignee="", evidence={})
    for i in range(10):
        s.upsert_alert(mk(i, 1000 + i))
    s.add_comment("A0", "u", "old"); s.add_comment("A9", "u", "new")
    assert s.prune_alerts(1005) == 5                                              # older than the cutoff
    assert s.get_alert("A0") is None and s.get_alert("A9")["comments"][0]["text"] == "new"
    assert s.prune_alerts(0, max_rows=2) == 3 and len(s.list_alerts()) == 2      # row cap keeps the newest


def test_raw_frame_ring_uses_a_snaplen(hub):
    """Bug: a ring of 20k jumbo/GRO frames could hold >1 GB."""
    hub.ingest_frame(1.0, F.udp("10.0.0.5", "10.0.0.6", 1, 2, b"x" * 8000))
    assert hub.packets[-1].length > 8000 and len(hub.raw[-1][2]) == 2048


def test_security_headers_and_script_pinned_csp(client):
    import base64, hashlib, re
    r = client.get("/")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    script = re.search(r"<script>(.*?)</script>", r.text, re.S).group(1)
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'self' 'sha256-{digest}'" in csp and "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "connect-src 'self'" in csp
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    api = client.get("/api/health")
    assert api.headers["cache-control"] == "no-store" and "content-security-policy" in api.headers


def test_cors_only_for_configured_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("LW_CORS_ORIGINS", "https://dash.example.app/")
    with TestClient(create_app(mode="demo", data_dir=tmp_path, start_source=False)) as c:
        ok = c.options("/api/auth/login", headers={"Origin": "https://dash.example.app", "Access-Control-Request-Method": "POST",
                                                  "Access-Control-Request-Headers": "authorization,content-type"})
        assert ok.headers["access-control-allow-origin"] == "https://dash.example.app" and "access-control-allow-credentials" not in ok.headers
        bad = c.options("/api/auth/login", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
        assert "access-control-allow-origin" not in bad.headers
        assert c.get("/config.js").status_code == 200                           # served same-origin; allowed by script-src 'self'


def test_no_cors_headers_by_default(client):
    r = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
