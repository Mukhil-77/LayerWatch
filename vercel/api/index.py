"""LayerWatch on Vercel: stateless PCAP analysis with the same detection engine as the full sensor.

POST /api/analyze  body = raw .pcap / .pcapng (<= 4 MB, Vercel's request limit is 4.5 MB)
GET  /api/health

Nothing is stored: the upload is written to /tmp, analysed in memory and deleted. Live capture, WebSockets and background
jobs cannot run on Vercel; use the full backend (Docker / VPS / Security Onion box) for those and point the dashboard at it.
Optional env: LW_ANALYZE_TOKEN (require header X-LW-Token), LW_TIME_BUDGET (seconds, default 40), LW_MAX_PACKETS (default 80000).
"""
import asyncio, base64, binascii, hmac, ipaddress, json, math, os, shutil, struct, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, HTTPException, Request                                   # noqa: E402
from fastapi.responses import JSONResponse                                            # noqa: E402

from lwcore import views                                                              # noqa: E402
from lwcore.config import DEFAULT_TH, Settings                                        # noqa: E402
from lwcore.hub import Hub, SourceError                                               # noqa: E402
from lwcore.schemas import _CTRL, _SWAP, clean                                                      # noqa: E402
from lwcore.sources.pcap import read_pcap                                             # noqa: E402
from lwcore.store import Store                                                        # noqa: E402

VERSION = "1.1.0"
MAX_BYTES = 4 * 1024 * 1024
MAX_PACKETS = int(os.environ.get("LW_MAX_PACKETS", "80000"))
TIME_BUDGET = float(os.environ.get("LW_TIME_BUDGET", "40"))
TOKEN = os.environ.get("LW_ANALYZE_TOKEN", "")
MAGIC = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a"}
RULES = ROOT / "rules" / "default.yml"

app = FastAPI(title="LayerWatch serverless analyzer", docs_url=None, redoc_url=None, openapi_url=None)


def _auth(request: Request):
    if TOKEN and not hmac.compare_digest(request.headers.get("x-lw-token", "").encode(), TOKEN.encode()):
        raise HTTPException(401, "Missing or wrong access token")


def _overrides(header: str) -> dict:
    """Tuning sent by the dashboard. Whitelisted keys only, every value validated; anything else is ignored or rejected."""
    if not header:
        return {}
    try:
        raw = json.loads(base64.b64decode(header, validate=True)[:8192])
        assert isinstance(raw, dict)
    except (binascii.Error, ValueError, AssertionError):
        raise HTTPException(400, "Invalid settings header")
    out: dict = {}
    th = raw.get("thresholds") or {}
    out["thresholds"] = {}
    for k, v in th.items():
        if k not in DEFAULT_TH:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not 0 < v <= 1e9:
            raise HTTPException(400, f"Threshold {k} must be a positive number")
        out["thresholds"][k] = float(v)
    try:
        out["trusted_sources"] = [str(ipaddress.ip_address(x)) for x in (raw.get("trusted_sources") or [])[:50]]
        if raw.get("home_net"):
            out["home_net"] = [str(ipaddress.ip_network(x, strict=False)) for x in raw["home_net"][:20]]
        ca = raw.get("critical_assets") or {}
        out["critical_assets"] = {str(ipaddress.ip_address(k)): min(2.0, max(1.0, float(v))) for k, v in list(ca.items())[:50]}
    except (ValueError, TypeError):
        raise HTTPException(400, "Invalid address in settings")
    out["disabled_detectors"] = [str(x)[:40] for x in (raw.get("disabled_detectors") or [])[:30]]
    out["_disabled_rules"] = [int(x) for x in (raw.get("disabled_rules") or [])[:50] if isinstance(x, int)]
    return out


def _complete(body: bytes) -> bool:
    """True when the file's record structure ends exactly at the end of the file (readers silently stop at a cut-off record)."""
    m = body[:4]
    if m == b"\x0a\x0d\x0d\x0a":                                   # pcapng: a chain of length-prefixed blocks
        end = "<" if body[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        pos = 0
        while pos + 12 <= len(body):
            (ln,) = struct.unpack(end + "I", body[pos + 4:pos + 8])
            if ln < 12 or ln % 4 or pos + ln > len(body):
                return False
            pos += ln
        return pos == len(body)
    end = "<" if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    pos = 24
    while pos + 16 <= len(body):
        (incl,) = struct.unpack(end + "I", body[pos + 8:pos + 12])
        if incl > 0x40000:
            return False
        pos += 16 + incl
    return pos == len(body)


def _deep(v):
    """Neutralise HTML metacharacters and control characters in every string of the response (the UI also escapes on output)."""
    if isinstance(v, str):
        return _CTRL.sub("?", v).translate(_SWAP)[:600]
    if isinstance(v, (list, tuple)):
        return [_deep(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _deep(x) for k, x in v.items()}
    return v


def analyse(body: bytes, name: str, ov: dict) -> dict:
    t0 = time.time()
    disabled_rules = set(ov.pop("_disabled_rules", []))
    st = Settings(**{k: v for k, v in ov.items() if v not in ({}, [])})
    st.thresholds = {**DEFAULT_TH, **st.thresholds}
    work = Path(tempfile.mkdtemp(prefix="lw-"))
    try:
        (work / "in.pcap").write_bytes(body)
        hub = Hub(Store(":memory:"), st, work, RULES)
        for r in hub.rules.rules:
            if r["id"] in disabled_rules:
                r["enabled"] = False
        stamps, truncated, error, first, last, nbytes = [], False, "", None, None, 0
        try:
            for ts, buf in read_pcap(work / "in.pcap"):
                if len(stamps) >= MAX_PACKETS or (len(stamps) % 500 == 0 and time.time() - t0 > TIME_BUDGET):
                    truncated = True
                    break
                hub.ingest_frame(ts, buf)
                stamps.append(ts); nbytes += len(buf)
                first = ts if first is None else first; last = ts
        except SourceError as e:
            raise HTTPException(400, str(e))
        except Exception as e:                                  # truncated / corrupt capture: keep what was read
            if not stamps:
                raise HTTPException(400, "Could not read this capture (is it a valid pcap/pcapng with Ethernet frames?)")
            truncated, error = True, f"capture ended early: {type(e).__name__}"
        if not truncated and not _complete(body):
            truncated, error = True, "capture file is incomplete (cut off mid-record); results cover what could be read"
        hub.flush_store()
        alerts = hub.store.list_alerts(limit=1000)
        from lwcore import mitre
        for a in alerts:
            a["tactic"] = mitre.tactic(a["mitre"]) if a["mitre"] else ""
        # packet sample: detector-flagged packets first, then the earliest others
        pk = list(hub.packets)
        flagged = [p for p in pk if p.threat][:150]
        chosen = {p.no: p for p in flagged}
        for p in pk:
            if len(chosen) >= 300:
                break
            chosen.setdefault(p.no, p)
        sample = sorted(chosen.values(), key=lambda p: p.no)
        details, streams, firsts = {}, {}, {}
        for p in sample:
            d = views.packet_detail(hub, p.no)
            if d:
                details[str(p.no)] = {"tree": d["tree"], "hex": d["hex"], "community_id": d["community_id"],
                                      "packet": {k: d["packet"][k] for k in ("info", "proto", "src", "dst", "length")}}
            if p.payload and p.community_id:
                txt = "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in p.payload[:400])
                firsts.setdefault(p.community_id, p.src)
                streams.setdefault(p.community_id, []).append({"side": "client" if p.src == firsts[p.community_id] else "server",
                                                               "text": clean(txt, 400), "ts": p.ts})
        span = max((last or 0) - (first or 0), 1e-6)
        buckets = [0] * 60
        for ts in stamps:
            buckets[min(59, int((ts - first) / span * 60))] += 1
        step = span / 60
        flows = sorted(hub.flows.values(), key=lambda f: -f.bytes)[:300]
        sev = {k: sum(1 for a in alerts if a["severity"] == k and a["status"] in ("New", "Investigating")) for k in ("crit", "high", "med", "low", "info")}
        ov_ = views.overview(hub)
        ov_.update(severity=sev, open_alerts=sum(sev.values()), total_packets=len(stamps), total_bytes=nbytes, flows=len(hub.flows),
                   pps=round(len(stamps) / span), bps=round(nbytes * 8 / span), source={"kind": "pcap", "label": "Uploaded capture: " + clean(name, 60)}, warning="")
        return _deep({"name": clean(name, 80), "packets": len(stamps), "bytes": nbytes, "first_ts": first, "last_ts": last, "truncated": truncated, "error": error,
                "seconds": round(time.time() - t0, 2), "alerts": alerts, "flows": [f.model_dump() for f in flows], "hosts": views.hosts(hub),
                "events": [list(e) for e in list(hub.events)[-800:]], "packets_sample": [p.wire() for p in sample], "details": details, "streams": streams,
                "analytics": views.analytics(hub), "overview": ov_, "timeline": [round(c / max(step, 1e-6)) for c in buckets], "step_s": step,
                "detectors": [{"name": d.name, "mitre": d.mitre, "description": d.description, "enabled": d.name not in st.disabled_detectors, "errors": hub.errors.get(d.name, 0)} for d in hub.detectors],
                "rules": [{"id": r["id"], "name": r["name"], "source": r.get("source", ""), "severity": r.get("severity", "med"), "mitre": r.get("mitre", ""),
                           "enabled": r["enabled"], "hits": hub.rules.hits.get(r["id"], 0)} for r in hub.rules.rules],
                "settings": st.model_dump(exclude={"telegram_token", "telegram_chat", "webhook_url", "slack_url", "smtp_user", "smtp_host", "smtp_to"})})
    finally:
        shutil.rmtree(work, ignore_errors=True)


@app.get("/api/health")
async def health():
    return {"ok": True, "name": "LayerWatch", "mode": "serverless", "version": VERSION, "auth_required": bool(TOKEN), "max_bytes": MAX_BYTES}


@app.post("/api/analyze")
async def analyze(request: Request):
    _auth(request)
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BYTES:
        raise HTTPException(413, f"Capture too large: limit is {MAX_BYTES // (1024 * 1024)} MB on Vercel. Trim it first (editcap -c 50000 in.pcap out.pcap) or use the full backend.")
    body = await request.body()
    if len(body) > MAX_BYTES:
        raise HTTPException(413, f"Capture too large: limit is {MAX_BYTES // (1024 * 1024)} MB on Vercel.")
    if len(body) < 24 or body[:4] not in MAGIC:
        raise HTTPException(400, "Not a pcap or pcapng file")
    ov = _overrides(request.headers.get("x-lw-settings", ""))
    name = request.headers.get("x-lw-filename", "capture.pcap")
    res = await asyncio.to_thread(analyse, body, name, ov)
    return JSONResponse(res, headers={"Cache-Control": "no-store"})
