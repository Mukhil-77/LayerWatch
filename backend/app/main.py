"""LayerWatch API. Run:  uvicorn app.main:app   (see README for modes and privileges)."""
import asyncio, base64, csv, hashlib, io, json, logging, os, re, secrets, time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, frames, reports, response, views
from .auth import current_user, require
from .config import DATA_DIR, Env, Settings, load_settings, save_settings
from .dfilter import FilterError, compile_filter
import shutil
from .hub import Hub, RULES_PATH
from . import scheduler as _sched   # noqa: F401
from .sources.pcap import PcapReplay
from .store import Store, check_pw, hash_pw

log = logging.getLogger("layerwatch")
VERSION = "1.1.0"
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
SAFE_NAME = re.compile(r"[^A-Za-z0-9._ \-±]")


_DUMMY_HASH = hash_pw("layerwatch-dummy")


class Login(BaseModel):
    username: str
    password: str


class AlertPatch(BaseModel):
    status: str | None = None
    assignee: str | None = None


class Comment(BaseModel):
    text: str


class SourceReq(BaseModel):
    mode: str                       # demo | live | pcap | securityonion | elastic
    iface: str = ""
    bpf: str = ""
    promisc: bool = True
    file: str = ""
    speed: float = 1.0


class BlockReq(BaseModel):
    ip: str
    dry_run: bool = True
    confirm: bool = False


class QueryReq(BaseModel):
    name: str
    query: str
    scope: str = "All"


class SchedReq(BaseModel):
    name: str
    range_hours: int = 24
    frequency: str = "daily"
    hour: int = 7
    recipients: list[str] = []


class UserReq(BaseModel):
    username: str
    password: str
    role: str


def _secret(data: Path) -> str:
    if Env.secret:
        return Env.secret
    p = data / "secret.key"
    if not p.exists():
        data.mkdir(parents=True, exist_ok=True)
        p.write_text(secrets.token_urlsafe(48)); os.chmod(p, 0o600)
    return p.read_text()


def _seed_users(store: Store, mode: str):
    if store.list_users():
        return
    for role in ("admin", "analyst", "viewer"):
        pw = os.environ.get(f"LW_{role.upper()}_PASSWORD") or (Env.demo_password if mode == "demo" else secrets.token_urlsafe(12))
        store.add_user(role, pw, role)
        if mode != "demo" and not os.environ.get(f"LW_{role.upper()}_PASSWORD"):
            log.warning("Created user %s with generated password: %s (set LW_%s_PASSWORD to choose your own)", role, pw, role.upper())


DEMO_INDICATORS = ["91.214.124.7", "103.41.167.2", "45.155.205.9", "c2.evil-feed.example",
                   hashlib.md5(b"771,4865-49195,0-10-11,29-23,0", usedforsecurity=False).hexdigest()]      # JA3 of the demo client hello   # synthetic, NOT real threat intel


def make_source(hub: Hub, r: SourceReq):
    from .sources.simulator import Simulator
    if r.mode == "demo":
        return Simulator(speed=Env.demo_speed)
    if r.mode == "live":
        from .sources.live import LiveInterfaceSource
        if not r.iface:
            raise HTTPException(400, "iface is required for live capture")
        return LiveInterfaceSource(r.iface, r.bpf, r.promisc)
    if r.mode == "pcap":
        p = (hub.data_dir / "pcaps" / Path(r.file).name)
        if not p.exists():
            raise HTTPException(404, "PCAP not found")
        return PcapReplay(p, r.speed)
    if r.mode == "securityonion":
        from .sources.securityonion import SecurityOnionSource
        return SecurityOnionSource(Env.eve, Env.zeek)
    if r.mode == "elastic":
        from .sources.elastic import ElasticsearchSource
        return ElasticsearchSource(Env.es_url, Env.es_index, Env.es_user, Env.es_pass, Env.es_verify)
    raise HTTPException(400, "Unknown mode")


def _build_csp() -> str:
    """CSP: scripts only from the page's single inline block (pinned by SHA-256, so no 'unsafe-inline' for scripts), no
    third-party scripts, no framing; connections only to this server. Styles allow inline (the UI sets style attributes)."""
    script_src = "'self'"                                  # config.js is a same-origin file; the inline block is pinned by hash
    idx = FRONTEND / "index.html"
    if idx.exists():
        m = re.search(r"<script>(.*?)</script>", idx.read_text(encoding="utf-8"), re.S)
        if m:
            script_src = "'self' 'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode("utf-8")).digest()).decode() + "'"
    return (f"default-src 'none'; script-src {script_src}; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def create_app(mode: str | None = None, data_dir: Path | None = None, start_source: bool = True) -> FastAPI:
    data = Path(data_dir or DATA_DIR)
    mode = mode or Env.mode

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        data.mkdir(parents=True, exist_ok=True)
        (data / "pcaps").mkdir(exist_ok=True)
        auth.set_secret(_secret(data))
        store = Store(data / "layerwatch.db")
        settings = load_settings() if data == DATA_DIR else Settings()
        _seed_users(store, mode)
        rp = data / "rules.yml"                      # mutable copy; the shipped file is only a template
        if not rp.exists():
            shutil.copy(RULES_PATH, rp)
        hub = Hub(store, settings, data, rp)
        if mode == "demo":                                  # in memory only, so they can never leak into a real deployment
            for e in DEMO_INDICATORS:
                hub.intel.add(e, "demo-feed")
        try:
            from .ml.anomaly import FlowAnomaly
            hub.ml = FlowAnomaly()
        except Exception:
            hub.ml = None
        app.state.hub, app.state.limiter, app.state.mode = hub, auth.LoginLimiter(), mode
        await hub.start()
        if start_source:
            await hub.set_source(make_source(hub, SourceReq(mode=mode, iface=Settings().iface or os.environ.get("LW_IFACE", ""),
                                                            bpf=os.environ.get("LW_BPF", ""), file=os.environ.get("LW_PCAP", ""),
                                                            speed=float(os.environ.get("LW_SPEED", "1")))))
        yield
        await hub.stop()

    app = FastAPI(title="LayerWatch NIDS API", version=VERSION, lifespan=lifespan)
    H = lambda r: r.app.state.hub
    api = "/api"

    @app.get(api + "/health")
    async def health(request: Request):
        return {"ok": True, "version": VERSION, "mode": request.app.state.mode, "name": "LayerWatch"}

    @app.post(api + "/auth/login")
    async def login(body: Login, request: Request):
        ip = request.client.host if request.client else "?"
        request.app.state.limiter.check(ip)
        u = H(request).store.get_user(body.username)
        if not u:
            check_pw(body.password, _DUMMY_HASH)          # same work as a real check, so timing does not reveal valid usernames
        if not u or not check_pw(body.password, u["pw"]):
            request.app.state.limiter.fail(ip)
            H(request).store.audit(body.username, "login.failed", ip)
            raise HTTPException(401, "Wrong username or password")
        H(request).store.audit(u["username"], "login", ip)
        return {"token": auth.make_token(u["username"], u["role"]), "username": u["username"], "role": u["role"]}

    @app.get(api + "/me")
    async def me(u=Depends(current_user)):
        return u

    @app.get(api + "/overview")
    async def overview(request: Request, u=Depends(current_user)):
        return views.overview(H(request))

    @app.get(api + "/series")
    async def series(request: Request, seconds: int = Query(300, le=300), u=Depends(current_user)):
        return views.series(H(request), seconds)

    # ---- alerts
    @app.get(api + "/alerts")
    async def alerts(request: Request, severity: str | None = None, status: str | None = None, hours: float = 24, limit: int = Query(500, le=2000), u=Depends(current_user)):
        h = H(request)
        h.flush_store()
        from . import mitre
        rows = h.store.list_alerts(severity, status, h.ref_time() - hours * 3600 if hours else None, limit)
        for r in rows:
            r["tactic"] = mitre.tactic(r["mitre"]) if r["mitre"] else ""
        return rows

    @app.get(api + "/alerts/export")
    async def export(request: Request, fmt: str = "csv", u=Depends(current_user)):
        h = H(request); h.flush_store()
        rows = h.store.list_alerts(limit=5000)
        if fmt == "json":
            return JSONResponse(rows)
        out = io.StringIO()
        w = csv.writer(out)
        w.writerow(["id", "time_utc", "severity", "score", "name", "src", "dst", "mitre", "count", "status", "source"])
        for a in rows:
            cell = lambda v: ("'" + str(v)) if str(v)[:1] in "=+-@" else v          # neutralise CSV formula injection
            w.writerow([a["id"], time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(a["ts"])), a["severity"], a["score"], cell(a["name"]),
                        cell(a["src"]), cell(a["dst"]), cell(a["mitre"]), a["count"], a["status"], cell(a["source"])])
        return Response(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=alerts.csv"})

    @app.get(api + "/alerts/{aid}")
    async def alert(aid: str, request: Request, u=Depends(current_user)):
        h = H(request); h.flush_store()
        a = h.store.get_alert(aid)
        if not a:
            raise HTTPException(404, "Alert not found")
        from . import mitre
        a["mitre_name"] = mitre.TECH.get(a["mitre"], ("", ""))[0]
        a["tactic"] = mitre.tactic(a["mitre"]) if a["mitre"] else ""
        a["intel"] = {"src": h.intel.ips.get(a["src"]), "dst": h.intel.ips.get(a["dst"])}
        return a

    @app.patch(api + "/alerts/{aid}")
    async def alert_patch(aid: str, body: AlertPatch, request: Request, u=Depends(require("analyst"))):
        if body.status and body.status not in ("New", "Investigating", "Resolved", "False positive"):
            raise HTTPException(400, "Invalid status")
        a = H(request).update_alert(aid, u["username"], body.status, body.assignee)
        if not a:
            raise HTTPException(404, "Alert not found")
        return a

    @app.post(api + "/alerts/{aid}/comments")
    async def comment(aid: str, body: Comment, request: Request, u=Depends(require("analyst"))):
        H(request).store.add_comment(aid, u["username"], body.text)
        H(request).store.audit(u["username"], "alert.comment", aid)
        return {"ok": True}

    def _around(h: Hub, a: dict, secs: float):
        return [p for p in h.packets if abs(p.ts - a["ts"]) <= secs and (p.src in (a["src"], a["dst"]) or p.dst in (a["src"], a["dst"]))]

    @app.get(api + "/alerts/{aid}/packets")
    async def alert_packets(aid: str, request: Request, secs: float = Query(30, le=600), u=Depends(current_user)):
        h = H(request); a = h.alerts.get(aid) or h.store.get_alert(aid)
        if not a:
            raise HTTPException(404, "Alert not found")
        return [p.wire() for p in _around(h, a, secs)][:2000]

    @app.get(api + "/alerts/{aid}/pcap")
    async def alert_pcap(aid: str, request: Request, secs: float = Query(30, le=600), u=Depends(current_user)):
        h = H(request); a = h.alerts.get(aid) or h.store.get_alert(aid)
        if not a:
            raise HTTPException(404, "Alert not found")
        keys = a["src"], a["dst"]
        fr = []
        by_no = {p.no: p for p in h.packets}
        for no, ts, buf in h.raw:
            p = by_no.get(no)
            if p and abs(ts - a["ts"]) <= secs and (p.src in keys or p.dst in keys):
                fr.append((ts, buf))
        if not fr:
            raise HTTPException(404, "No raw packets retained for this alert (external sources keep metadata only)")
        return Response(frames.pcap_bytes(fr[:20000]), media_type="application/vnd.tcpdump.pcap",
                        headers={"Content-Disposition": f"attachment; filename={aid}.pcap"})

    # ---- flows / packets / hosts / hunt / analytics
    @app.get(api + "/flows")
    async def flows(request: Request, q: str = "", limit: int = Query(200, le=2000), u=Depends(current_user)):
        h = H(request)
        rows = sorted(h.flows.values(), key=lambda f: -f.last)
        if q:
            rows = [f for f in rows if q in f"{f.src} {f.dst} {f.app} {f.proto} {f.id}"]
        return [f.model_dump() for f in rows[:limit]]

    @app.get(api + "/packets")
    async def packets(request: Request, limit: int = Query(200, le=2000), filter: str = "", u=Depends(current_user)):
        try:
            flt = compile_filter(filter)
        except FilterError as e:
            raise HTTPException(400, f"Display filter error: {e}")
        out = []
        for p in reversed(H(request).packets):
            if flt(p):
                out.append(p.wire())
                if len(out) >= limit:
                    break
        return out

    @app.get(api + "/packets/{no}")
    async def packet(no: int, request: Request, u=Depends(current_user)):
        d = views.packet_detail(H(request), no)
        if not d:
            raise HTTPException(404, "Packet is no longer in the ring buffer")
        return d

    @app.get(api + "/streams/{cid:path}")
    async def stream(cid: str, request: Request, u=Depends(current_user)):
        """Follow stream: payload lines for one Community ID, text-sanitised (credentials are already masked)."""
        h, out = H(request), []
        first = None
        for p in h.packets:
            if p.community_id == cid and p.payload:
                first = first or p.src
                txt = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in p.payload[:400])
                out.append({"side": "client" if p.src == first else "server", "text": txt, "ts": p.ts})
        return out[:300]

    @app.get(api + "/hosts")
    async def hosts(request: Request, u=Depends(current_user)):
        return views.hosts(H(request))

    @app.get(api + "/hunt")
    async def hunt(request: Request, q: str = "", scope: str = "All", limit: int = Query(300, le=1000), u=Depends(current_user)):
        h, toks = H(request), q.lower().split()
        rows = []
        if scope in ("All", "Flow"):
            rows += [["Flow", f.last, f.src, f.dst, f"{f.app} {f.packets} pkts {f.bytes} B", ""] for f in h.flows.values()]
        rows += [list(e) for e in h.events if scope in ("All", e[0])]
        if toks:
            rows = [r for r in rows if all(t in " ".join(str(x) for x in r).lower() for t in toks)]
        rows.sort(key=lambda r: -r[1])
        return rows[:limit]

    @app.get(api + "/analytics")
    async def analytics(request: Request, u=Depends(current_user)):
        return views.analytics(H(request))

    # ---- rules / detectors
    @app.get(api + "/rules")
    async def rules(request: Request, u=Depends(current_user)):
        e = H(request).rules
        return [{"id": r["id"], "name": r["name"], "source": r.get("source", ""), "severity": r.get("severity", "med"),
                 "mitre": r.get("mitre", ""), "enabled": r["enabled"], "hits": e.hits.get(r["id"], 0)} for r in e.rules]

    @app.patch(api + "/rules/{rid}")
    async def rule_toggle(rid: int, enabled: bool, request: Request, u=Depends(require("analyst"))):
        if not H(request).rules.set_enabled(rid, enabled):
            raise HTTPException(404, "Rule not found")
        H(request).store.audit(u["username"], "rule.toggle", f"{rid}={enabled}")
        return {"id": rid, "enabled": enabled}

    @app.post(api + "/rules/reload")
    async def rules_reload(request: Request, u=Depends(require("analyst"))):
        H(request).rules.load()
        return {"loaded": len(H(request).rules.rules)}

    @app.post(api + "/rules/import")
    async def rules_import(request: Request, u=Depends(require("admin"))):
        text = (await request.body()).decode("utf-8", "replace")[:2_000_000]
        res = H(request).rules.add_imported(text)
        H(request).store.audit(u["username"], "rules.import", str(res))
        return res

    @app.post(api + "/intel/reload")
    async def intel_reload(request: Request, u=Depends(require("analyst"))):
        h = H(request); h.intel.load()
        return {"ips": len(h.intel.ips), "domains": len(h.intel.domains)}

    @app.get(api + "/detectors")
    async def detectors(request: Request, u=Depends(current_user)):
        h = H(request)
        return [{"name": d.name, "mitre": d.mitre, "description": d.description, "enabled": d.name not in h.s.disabled_detectors,
                 "errors": h.errors.get(d.name, 0)} for d in h.detectors]

    @app.patch(api + "/detectors/{name}")
    async def detector_toggle(name: str, enabled: bool, request: Request, u=Depends(require("admin"))):
        h = H(request)
        if name not in {d.name for d in h.detectors}:
            raise HTTPException(404, "Unknown detector")
        off = set(h.s.disabled_detectors)
        (off.discard if enabled else off.add)(name)
        h.s.disabled_detectors = sorted(off)
        save_settings(h.s); h.store.audit(u["username"], "detector.toggle", f"{name}={enabled}")
        return {"name": name, "enabled": enabled}

    # ---- sensors / interfaces / source / capture
    @app.get(api + "/sensors")
    async def sensors(request: Request, u=Depends(current_user)):
        return views.sensors(H(request))

    @app.get(api + "/interfaces")
    async def interfaces(u=Depends(current_user)):
        return views.interfaces()

    @app.get(api + "/source")
    async def source(request: Request, u=Depends(current_user)):
        h = H(request)
        return {"active": h.source.status() if h.source else None, "warning": h.warning, "paused": h.paused,
                "modes": ["demo", "live", "pcap", "securityonion", "elastic"]}

    @app.post(api + "/source")
    async def set_source(body: SourceReq, request: Request, u=Depends(require("admin"))):
        h = H(request)
        await h.set_source(make_source(h, body))
        h.store.audit(u["username"], "source.set", body.mode)
        return {"ok": True, "mode": body.mode}

    @app.post(api + "/capture/{action}")
    async def capture(action: str, request: Request, u=Depends(require("analyst"))):
        h = H(request)
        if action in ("pause", "resume"):
            h.paused = action == "pause"
        elif action == "stop":
            await h.stop_source()
        else:
            raise HTTPException(400, "Use pause, resume or stop (start via POST /api/source)")
        h.store.audit(u["username"], f"capture.{action}")
        return {"paused": h.paused}

    # ---- pcaps
    @app.get(api + "/pcaps")
    async def pcaps(u=Depends(current_user)):
        d = data / "pcaps"
        return [{"name": f.name, "size": f.stat().st_size, "modified": f.stat().st_mtime} for f in sorted(d.glob("*.pcap*"))]

    @app.post(api + "/pcaps")
    async def pcap_upload(request: Request, file: UploadFile = File(...), u=Depends(require("analyst"))):
        name = SAFE_NAME.sub("_", Path(file.filename or "upload.pcap").name)
        if not name.lower().endswith((".pcap", ".pcapng")):
            raise HTTPException(400, "Only .pcap and .pcapng files are accepted")
        dest, size = data / "pcaps" / name, 0
        with open(dest, "wb") as f:
            while chunk := await file.read(1 << 20):
                size += len(chunk)
                if size > 500 * 1024 * 1024:
                    f.close(); dest.unlink(missing_ok=True)
                    raise HTTPException(413, "PCAP larger than 500 MB")
                f.write(chunk)
        H(request).store.audit(u["username"], "pcap.upload", name)
        return {"name": name, "size": size}

    @app.post(api + "/pcaps/{name}/replay")
    async def pcap_replay(name: str, request: Request, speed: float = 1.0, u=Depends(require("analyst"))):
        h = H(request)
        await h.set_source(make_source(h, SourceReq(mode="pcap", file=name, speed=speed)))
        h.store.audit(u["username"], "pcap.replay", f"{name} x{speed}")
        return {"ok": True}

    @app.delete(api + "/pcaps/{name}")
    async def pcap_delete(name: str, request: Request, u=Depends(require("admin"))):
        p = data / "pcaps" / Path(name).name
        if not p.exists():
            raise HTTPException(404, "Not found")
        p.unlink(); H(request).store.audit(u["username"], "pcap.delete", name)
        return {"ok": True}

    # ---- settings / users / response / reports / ml / audit
    @app.get(api + "/settings")
    async def get_settings(request: Request, u=Depends(current_user)):
        return H(request).s.model_dump(exclude={"telegram_token"})

    @app.put(api + "/settings")
    async def put_settings(body: Settings, request: Request, u=Depends(require("admin"))):
        h = H(request)
        try:
            body.networks()
        except ValueError as e:
            raise HTTPException(400, f"Invalid HOME_NET: {e}")
        for url in (body.webhook_url, body.slack_url):
            if url and not url.lower().startswith(("http://", "https://")):
                raise HTTPException(400, "Webhook URLs must start with http:// or https://")
        for k, v in body.model_dump().items():
            if k not in body.model_fields_set:          # partial updates: only touch what the client sent
                continue
            if k == "thresholds":
                v = {**h.s.thresholds, **v}
            setattr(h.s, k, v)
        h.ctx.refresh(); save_settings(h.s)
        h.store.audit(u["username"], "settings.update")
        return {"ok": True}

    @app.get(api + "/users")
    async def users(request: Request, u=Depends(require("admin"))):
        return H(request).store.list_users()

    @app.post(api + "/users")
    async def add_user(body: UserReq, request: Request, u=Depends(require("admin"))):
        if body.role not in auth.ROLES or len(body.password) < 8:
            raise HTTPException(400, "Role must be admin/analyst/viewer and password at least 8 characters")
        H(request).store.add_user(body.username, body.password, body.role)
        H(request).store.audit(u["username"], "user.add", f"{body.username}:{body.role}")
        return {"ok": True}

    @app.post(api + "/response/block")
    async def block(body: BlockReq, request: Request, u=Depends(require("admin"))):
        h = H(request)
        if not h.s.active_response:
            raise HTTPException(403, "Active response is disabled in Settings")
        try:
            cmds = response.plan_block(body.ip, h.s.never_block)
        except response.ResponseError as e:
            raise HTTPException(400, str(e))
        if body.dry_run or not body.confirm:
            return {"dry_run": True, "commands": cmds}
        res = response.execute(cmds)
        h.store.audit(u["username"], "response.block", body.ip)
        return {"dry_run": False, "results": res}

    @app.get(api + "/reports/summary")
    async def rep_summary(request: Request, hours: int = Query(24, le=720), u=Depends(current_user)):
        h = H(request); h.flush_store()
        return reports.summary(h, hours)

    @app.get(api + "/reports/pdf")
    async def rep_pdf(request: Request, hours: int = Query(24, le=720), u=Depends(current_user)):
        h = H(request); h.flush_store()
        return Response(reports.pdf(h, hours), media_type="application/pdf", headers={"Content-Disposition": "attachment; filename=layerwatch-report.pdf"})

    @app.post(api + "/notify/test")
    async def notify_test(request: Request, u=Depends(require("admin"))):
        from .notify import send
        a = dict(id="LW-TEST", severity="info", name="LayerWatch test notification", src="10.0.0.1", dst="10.0.0.2", mitre="", score=0)
        n = await send(H(request).s, a)
        H(request).store.audit(u["username"], "notify.test", f"delivered={n}")
        return {"delivered": n}

    @app.get(api + "/history")
    async def history(request: Request, range: str = "1h", u=Depends(current_user)):
        if range not in ("5m", "1h", "24h", "7d"):
            raise HTTPException(400, "range must be 5m, 1h, 24h or 7d")
        return H(request).history(range)

    # saved hunt queries (persisted)
    @app.get(api + "/queries")
    async def queries(request: Request, u=Depends(current_user)):
        return H(request).store.list_queries()

    @app.post(api + "/queries")
    async def add_query(body: QueryReq, request: Request, u=Depends(require("analyst"))):
        if not body.name.strip() or not body.query.strip():
            raise HTTPException(400, "name and query are required")
        return {"id": H(request).store.add_query(u["username"], body.name.strip(), body.query.strip(), body.scope)}

    @app.delete(api + "/queries/{qid}")
    async def del_query(qid: int, request: Request, u=Depends(require("analyst"))):
        if not H(request).store.delete_query(qid, u["username"], u["role"] == "admin"):
            raise HTTPException(404, "Not found, or not yours")
        return {"ok": True}

    # scheduled reports
    @app.get(api + "/schedules")
    async def schedules(request: Request, u=Depends(current_user)):
        return H(request).store.list_schedules()

    @app.post(api + "/schedules")
    async def add_schedule(body: SchedReq, request: Request, u=Depends(require("analyst"))):
        from .scheduler import PERIOD
        if body.frequency not in PERIOD or not 0 <= body.hour <= 23 or not 1 <= body.range_hours <= 720:
            raise HTTPException(400, "frequency must be hourly/daily/weekly/monthly, hour 0-23, range 1-720 h")
        if any("@" not in r or len(r) > 200 for r in body.recipients):
            raise HTTPException(400, "Invalid recipient address")
        sid = H(request).store.add_schedule(body.name.strip() or "Report", body.range_hours, body.frequency, body.hour, body.recipients, u["username"])
        H(request).store.audit(u["username"], "schedule.add", f"{body.name} {body.frequency}")
        return {"id": sid}

    @app.patch(api + "/schedules/{sid}")
    async def schedule_toggle(sid: int, enabled: bool, request: Request, u=Depends(require("analyst"))):
        H(request).store.update_schedule(sid, enabled=enabled)
        return {"id": sid, "enabled": enabled}

    @app.delete(api + "/schedules/{sid}")
    async def del_schedule(sid: int, request: Request, u=Depends(require("analyst"))):
        if not H(request).store.delete_schedule(sid):
            raise HTTPException(404, "Schedule not found")
        return {"ok": True}

    @app.post(api + "/schedules/{sid}/run")
    async def run_schedule(sid: int, request: Request, u=Depends(require("analyst"))):
        from . import scheduler
        h = H(request); h.flush_store()
        s = next((x for x in h.store.list_schedules() if x["id"] == sid), None)
        if not s:
            raise HTTPException(404, "Schedule not found")
        rep = scheduler.generate(h, s)
        sent = await asyncio.to_thread(_sched.send_email, h.s, f"LayerWatch report: {s['name']}", f"Attached: {rep['name']}", s["recipients"],
                                       [(rep["name"], rep["bytes"], "application/pdf")]) if s["recipients"] else 0
        return {"file_id": rep["id"], "name": rep["name"], "emailed": sent}

    @app.get(api + "/reports/files")
    async def report_files(request: Request, u=Depends(current_user)):
        return H(request).store.list_report_files()

    @app.get(api + "/reports/files/{fid}")
    async def report_file(fid: int, request: Request, u=Depends(current_user)):
        f = H(request).store.get_report_file(fid)
        reports_dir = (data / "reports").resolve()
        if not f or reports_dir not in Path(f["path"]).resolve().parents or not Path(f["path"]).exists():
            raise HTTPException(404, "Report not found")
        return FileResponse(f["path"], media_type="application/pdf", filename=f["name"])

    @app.get(api + "/ml/status")
    async def ml_status(request: Request, u=Depends(current_user)):
        h = H(request)
        m = data / "ml" / "metrics.json"
        return {"anomaly": h.ml.status() if h.ml else None, "supervised": json.loads(m.read_text()) if m.exists() else None}

    @app.get(api + "/audit")
    async def audit(request: Request, u=Depends(require("admin"))):
        return H(request).store.q("SELECT * FROM audit ORDER BY id DESC LIMIT 300")

    # ---- websocket
    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        try:
            auth.decode(sock.query_params.get("token", ""))
        except HTTPException:
            await sock.close(code=4401); return
        await sock.accept()
        h: Hub = sock.app.state.hub
        sub = h.subscribe()
        try:
            await sock.send_json({"t": "hello", "source": h.source.status() if h.source else None})
            while True:
                await sock.send_json(await sub.q.get())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            h.subs.discard(sub)

    csp = _build_csp()
    origins = [o.strip().rstrip("/") for o in os.environ.get("LW_CORS_ORIGINS", "").split(",") if o.strip()]
    if origins:                                            # dashboard hosted elsewhere (e.g. Vercel): bearer tokens, so no cookies/credentials
        app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type"], max_age=600)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = csp
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    if FRONTEND.exists():
        @app.get("/")
        def index():
            return FileResponse(FRONTEND / "index.html")
        app.mount("/", StaticFiles(directory=FRONTEND), name="static")
    return app


app = create_app()
