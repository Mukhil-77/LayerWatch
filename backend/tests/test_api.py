import io, time
import dpkt, pytest
from fastapi.testclient import TestClient
import fixtures as X
from app import frames as F
from app.main import create_app
from app.schemas import Finding


@pytest.fixture
def client(tmp_path):
    with TestClient(create_app(mode="demo", data_dir=tmp_path, start_source=False)) as c:
        yield c


def tok(c, role="admin", pw="demo"):
    r = c.post("/api/auth/login", json={"username": role, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def hub_of(c):
    return c.app.state.hub


def load_attacks(c):
    h = hub_of(c)
    for ts, b in sorted(X.port_scan() + X.brute(22) + X.web("/i.php?id=1' UNION SELECT NULL--") + X.ftp_login(), key=lambda x: x[0]):
        h.ingest_frame(ts, b)


def test_health_open_and_everything_else_needs_auth(client):
    assert client.get("/api/health").json()["name"] == "LayerWatch"
    for path in ("/api/alerts", "/api/overview", "/api/flows", "/api/settings", "/api/sensors"):
        assert client.get(path).status_code == 401
    assert client.get("/api/alerts", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_login_failures_are_rate_limited_and_audited(client):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "demo"}).status_code == 429


def test_roles(client):
    load_attacks(client)
    aid = client.get("/api/alerts", headers=tok(client, "viewer")).json()[0]["id"]
    assert client.patch(f"/api/alerts/{aid}", json={"status": "Resolved"}, headers=tok(client, "viewer")).status_code == 403
    assert client.patch(f"/api/alerts/{aid}", json={"status": "Resolved"}, headers=tok(client, "analyst")).status_code == 200
    assert client.put("/api/settings", json={}, headers=tok(client, "analyst")).status_code == 403
    assert client.get("/api/users", headers=tok(client, "analyst")).status_code == 403
    assert client.get("/api/users", headers=tok(client, "admin")).status_code == 200
    assert client.patch(f"/api/alerts/{aid}", json={"status": "Bogus"}, headers=tok(client, "analyst")).status_code == 400


def test_alert_workflow_detail_comment_audit(client):
    load_attacks(client)
    H = tok(client, "analyst")
    a = next(a for a in client.get("/api/alerts", headers=H).json() if "SSH brute" in a["name"])
    d = client.get(f"/api/alerts/{a['id']}", headers=H).json()
    assert d["tactic"] == "Credential Access" and d["mitre_name"] == "Brute Force" and d["evidence"]["service"] == "SSH"
    client.patch(f"/api/alerts/{a['id']}", json={"status": "Investigating", "assignee": "analyst"}, headers=H)
    client.post(f"/api/alerts/{a['id']}/comments", json={"text": "Checking auth.log"}, headers=H)
    d = client.get(f"/api/alerts/{a['id']}", headers=H).json()
    assert d["status"] == "Investigating" and d["assignee"] == "analyst" and d["comments"][0]["text"] == "Checking auth.log"
    assert any(r["action"] == "alert.update" for r in client.get("/api/audit", headers=tok(client)).json())
    assert client.get("/api/alerts?status=Investigating", headers=H).json()[0]["id"] == a["id"]
    assert client.get("/api/alerts/LW-99999", headers=H).status_code == 404


def test_csv_export_neutralises_formula_injection(client):
    h = hub_of(client)
    h.finding(Finding(detector="x", name='=HYPERLINK("http://evil","click")', severity="low", mitre="", src="1.1.1.1", ts=time.time()))
    r = client.get("/api/alerts/export", headers=tok(client))
    assert r.headers["content-type"].startswith("text/csv") and "'=HYPERLINK" in r.text
    assert isinstance(client.get("/api/alerts/export?fmt=json", headers=tok(client)).json(), list)


def test_packets_filter_detail_and_no_secrets(client):
    load_attacks(client)
    H = tok(client, "viewer")
    assert client.get("/api/packets?filter=__import__('os')", headers=H).status_code == 400
    rows = client.get("/api/packets?filter=ip.addr==10.0.0.52 %26%26 tcp.port==21", headers=H).json()
    assert rows and all("10.0.0.52" in (r[2], r[3]) for r in rows)
    d = client.get(f"/api/packets/{rows[0][0]}", headers=H)
    assert d.status_code == 200 and d.json()["tree"][0]["layer"].startswith("Frame")
    assert "hunter2" not in d.text
    assert client.get("/api/packets/99999999", headers=H).status_code == 404
    web = client.get("/api/packets?filter=http", headers=H).json()[0]
    assert "UNION SELECT" in str(client.get(f"/api/packets/{web[0]}", headers=H).json()["packet"]["info"])   # delivered as data; UI escapes it


def test_alert_packets_and_carved_pcap(client):
    load_attacks(client)
    H = tok(client)
    a = next(a for a in client.get("/api/alerts", headers=H).json() if "port scan" in a["name"])
    assert len(client.get(f"/api/alerts/{a['id']}/packets?secs=30", headers=H).json()) > 100
    r = client.get(f"/api/alerts/{a['id']}/pcap", headers=H)
    assert r.status_code == 200 and sum(1 for _ in dpkt.pcap.Reader(io.BytesIO(r.content))) > 100


def test_flows_hosts_hunt_analytics_overview_sensors(client):
    load_attacks(client); hub_of(client).flush_store()
    H = tok(client, "viewer")
    assert client.get("/api/flows?q=45.155.205.9", headers=H).json()
    assert any(h["ip"] == "10.0.0.5" and h["risk"] > 0 for h in client.get("/api/hosts", headers=H).json())
    assert client.get("/api/hunt?q=T1190", headers=H).json()
    assert client.get("/api/hunt?scope=HTTP", headers=H).json()
    an = client.get("/api/analytics", headers=H).json()
    assert an["attack_types"] and any(m["id"] == "T1046" for m in an["mitre"]) and len(an["heatmap"]) == 7 and an["origins"]
    ov = client.get("/api/overview", headers=H).json()
    assert ov["severity"] and ov["total_packets"] > 200 and ov["rules"]["loaded"] >= 7
    s = client.get("/api/sensors", headers=H).json()
    assert "services" in s and "capture" in s
    assert isinstance(client.get("/api/interfaces", headers=H).json(), list)
    assert client.get("/api/detectors", headers=H).json()[0]["name"]


def test_pcap_upload_validation_and_replay(client, tmp_path):
    H = tok(client, "analyst")
    pcap = F.pcap_bytes(sorted(X.port_scan(60) + X.brute(22), key=lambda x: x[0]))
    assert client.post("/api/pcaps", files={"file": ("evil.exe", pcap)}, headers=H).status_code == 400
    r = client.post("/api/pcaps", files={"file": ("../../etc/attack scan.pcap", pcap)}, headers=H)
    assert r.status_code == 200 and "/" not in r.json()["name"] and (tmp_path / "pcaps" / r.json()["name"]).exists()
    assert client.get("/api/pcaps", headers=H).json()[0]["size"] == len(pcap)
    assert client.post(f"/api/pcaps/{r.json()['name']}/replay?speed=50", headers=H).status_code == 200
    time.sleep(2.5)
    assert client.get("/api/source", headers=H).json()["active"]["kind"] == "pcap"
    assert any("SSH brute force" in a["name"] for a in client.get("/api/alerts", headers=H).json())
    assert client.delete("/api/pcaps/x.pcap", headers=H).status_code == 403


def test_settings_roundtrip_and_validation(client):
    A = tok(client)
    s = client.get("/api/settings", headers=A).json()
    s["thresholds"]["scan_ports"] = 500
    assert client.put("/api/settings", json=s, headers=A).status_code == 200
    assert hub_of(client).s.thresholds["scan_ports"] == 500
    s["home_net"] = ["not-a-network"]
    assert client.put("/api/settings", json=s, headers=A).status_code == 400


def test_rules_and_detector_management(client):
    A = tok(client)
    assert client.patch("/api/rules/9000010?enabled=false", headers=A).json()["enabled"] is False
    assert not next(r for r in client.get("/api/rules", headers=A).json() if r["id"] == 9000010)["enabled"]
    assert client.patch("/api/rules/1?enabled=true", headers=A).status_code == 404
    res = client.post("/api/rules/import", content='alert tcp any any -> any 80 (msg:"X"; content:"abc"; sid:4242;)', headers=A).json()
    assert res["added"] == 1
    assert client.patch("/api/detectors/Port scan?enabled=false", headers=A).status_code == 200
    assert "Port scan" in hub_of(client).s.disabled_detectors
    assert client.patch("/api/detectors/Nope?enabled=false", headers=A).status_code == 404


def test_active_response_is_off_dry_run_and_protected(client):
    A = tok(client)
    assert client.post("/api/response/block", json={"ip": "45.155.205.9"}, headers=A).status_code == 403
    assert client.post("/api/response/block", json={"ip": "45.155.205.9"}, headers=tok(client, "analyst")).status_code == 403
    s = client.get("/api/settings", headers=A).json(); s["active_response"] = True
    client.put("/api/settings", json=s, headers=A)
    r = client.post("/api/response/block", json={"ip": "45.155.205.9"}, headers=A).json()
    assert r["dry_run"] and r["commands"]
    assert client.post("/api/response/block", json={"ip": "45.155.205.9", "dry_run": False}, headers=A).json()["dry_run"]   # no confirm: still dry
    assert client.post("/api/response/block", json={"ip": "10.0.0.1"}, headers=A).status_code == 400       # never-block list
    assert client.post("/api/response/block", json={"ip": "1.1.1.1; rm -rf /"}, headers=A).status_code == 400


def test_reports(client):
    load_attacks(client); hub_of(client).flush_store()
    H = tok(client)
    s = client.get("/api/reports/summary", headers=H).json()
    assert s["incidents"] >= 3 and s["recommendations"]
    r = client.get("/api/reports/pdf", headers=H)
    assert r.content.startswith(b"%PDF")


def test_websocket_auth_and_live_feed(client):
    with pytest.raises(Exception):
        with client.websocket_connect("/ws?token=bad"):
            pass
    t = tok(client)["Authorization"][7:]
    with client.websocket_connect(f"/ws?token={t}") as ws:
        assert ws.receive_json()["t"] == "hello"
        load_attacks(client)
        seen = set()
        deadline = time.time() + 5
        while time.time() < deadline and not {"packets", "alerts", "metrics"} <= seen:
            seen.add(ws.receive_json()["t"])
        assert {"packets", "alerts", "metrics"} <= seen


def test_websocket_backpressure_drops_oldest_and_counts(client):
    sub = hub_of(client).subscribe()
    for i in range(500):
        hub_of(client).publish({"t": "x", "i": i})
    assert sub.q.qsize() == 100 and sub.dropped == 400
    assert sub.q.get_nowait()["i"] == 400
