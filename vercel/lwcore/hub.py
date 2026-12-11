"""The pipeline: source -> parse -> flow table -> detectors -> alerts -> store + WebSocket fan-out."""
import asyncio, logging, time
from collections import Counter, deque
from pathlib import Path

from . import geo, scoring
from .config import DATA_DIR, Settings
from .detect import build
from .detect.base import Ctx
from .detect.intel import Intel
from .detect.rules import RuleEngine
from .parse import parse_frame, redact
from .rolling import RollingPcap
from .schemas import Alert, Finding, Flow, Host, Packet, clean
from .store import Store

log = logging.getLogger("layerwatch")
SEV_RANK = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "default.yml"


class SourceError(Exception):
    """Raised by a source that cannot start (no privilege, no interface, no files)."""


class Sub:
    def __init__(self):
        self.q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self.dropped = 0


class Hub:
    def __init__(self, store: Store, settings: Settings, data_dir: Path = DATA_DIR, rules_path: Path = RULES_PATH):
        self.store, self.s, self.data_dir = store, settings, Path(data_dir)
        self.ctx = Ctx(settings)
        self.intel = Intel(Path(data_dir) / "intel")
        self.rules = RuleEngine(rules_path)
        self.detectors = build(self.intel, self.rules)
        self.errors: Counter = Counter()
        self.packets: deque[Packet] = deque(maxlen=20000)
        self.raw: deque = deque(maxlen=20000)               # (no, ts, bytes) aligned with packets
        self.flows: dict[str, Flow] = {}
        self.hosts: dict[str, Host] = {}
        self.alerts: dict[str, dict] = {}
        self.alert_index: dict[tuple, str] = {}
        self.dirty: set[str] = set()
        self.events: deque = deque(maxlen=30000)            # hunt: (type, ts, src, dst, detail, tag)
        self.pno = 0
        self.alert_no = store.next_alert_no() - 1
        self.sec = [0, 0]
        self.minute = [0, 0, 0, 0]                           # minute, pkts, bytes, alerts
        self.series: deque = deque(maxlen=300)
        self.proto_bytes, self.flag_counts = Counter(), Counter()
        self.port_flows, self.size_hist = Counter(), Counter()
        self.pending_packets: deque = deque(maxlen=5000)
        self.pending_alerts: list[dict] = []
        self._buckets: dict = {}
        self.storm_dropped: Counter = Counter()
        self._storm_note: dict = {}
        self._n = 0
        self.subs: set[Sub] = set()
        self.sampled_out = 0
        self.source = None
        self.source_task: asyncio.Task | None = None
        self.warning = ""
        self.paused = False
        self.now = 0.0
        self.total_packets = self.total_bytes = 0
        self.notify_queue: list[dict] = []
        self.ml = None
        self.rolling: RollingPcap | None = None
        self._tasks: list[asyncio.Task] = []
        self._since_gc = 0.0

    # ---------------------------------------------------------------- ingest
    def ingest_frame(self, ts: float, buf: bytes):
        if self.paused:
            return
        self.pno += 1
        buf = redact(buf)
        p = parse_frame(buf, ts, self.pno)
        if p is None:
            self.pno -= 1
            return
        self.raw.append((p.no, ts, buf[:2048]))                  # snaplen 2048: bounds the ring even for jumbo/GRO frames
        if self.s.rolling_pcap:
            if self.rolling is None:
                self.rolling = RollingPcap(self.data_dir / "pcaps", self.s.rolling_max_mb * 1024 * 1024, 3600, self.s.rolling_keep)
            self.rolling.write(ts, buf)
        elif self.rolling is not None:
            self.rolling.close(); self.rolling = None
        try:
            self.ingest(p)
        except Exception:                                      # a single hostile packet must never stop capture
            self.errors["ingest"] += 1
            if self.errors["ingest"] == 1:
                log.exception("ingest failed for packet %s", p.no)

    def push(self, obj):
        """Entry point for sources that emit already-normalised objects (Suricata, Zeek, Elastic)."""
        if isinstance(obj, Packet):
            self.pno += 1; obj.no = self.pno; self.ingest(obj)
        elif isinstance(obj, Flow):
            old = self.flows.get(obj.id)
            self.flows[obj.id] = obj
            if not old:
                self.port_flows[obj.dport or 0] += 1
            self._host_touch(obj.src, obj.last, obj.bytes, obj.packets, None)
            self._host_touch(obj.dst, obj.last, 0, 0, obj.dport)
        elif isinstance(obj, Alert):
            self.add_external_alert(obj)
        elif isinstance(obj, tuple):
            self.events.append(obj)

    def ingest(self, p: Packet):
        if p.ts > self.now:
            self.now = p.ts
        self.packets.append(p)
        self._n += 1
        if self._n % 4096 == 0:
            self._trim()
        n = p.length
        self.sec[0] += 1; self.sec[1] += n
        self.total_packets += 1; self.total_bytes += n
        self.proto_bytes[p.proto] += n
        self.size_hist[min(n // 128, 12)] += 1
        for ch in p.flags:
            self.flag_counts[ch] += 1
        self._flow(p)
        self._host(p)
        m = p.meta
        if "dns_q" in m and not m.get("dns_resp"):
            self.events.append(("DNS", p.ts, p.src, p.dst, clean(p.info), ""))
        elif "http_uri" in m:
            self.events.append(("HTTP", p.ts, p.src, p.dst, clean(f"{m['http_method']} {m['http_uri'][:140]}"), ""))
        elif "tls_version" in m:
            self.events.append(("TLS", p.ts, p.src, p.dst, clean(f"TLS 0x{m['tls_version']:04x} {m.get('sni', '')}"), ""))
        off = self.s.disabled_detectors
        for d in self.detectors:
            if d.name in off:
                continue
            try:
                for f in d.on_packet(p, self.ctx):
                    self.finding(f, p)
            except Exception:
                self.errors[d.name] += 1
                if self.errors[d.name] == 1:
                    log.exception("detector %s failed", d.name)
        self.pending_packets.append(p)
        if p.ts - self._since_gc > 30:
            self._since_gc = p.ts
            self.gc()

    def _flow(self, p: Packet):
        key = p.community_id or f"{p.src}>{p.dst}:{p.proto}"
        f = self.flows.get(key)
        if f is None:
            if len(self.flows) > 50000:
                for k in sorted(self.flows, key=lambda k: self.flows[k].last)[:5000]:
                    del self.flows[k]
            g = geo.lookup(p.dst) or geo.lookup(p.src)
            f = Flow(id=key, src=p.src, dst=p.dst, sport=p.sport, dport=p.dport, proto=p.proto, app=p.app or p.proto,
                     first=p.ts, last=p.ts, country=g["cc"] if g else None, state="NEW")
            self.flows[key] = f
            self.port_flows[p.dport or 0] += 1
        f.packets += 1; f.bytes += p.length; f.last = p.ts
        if p.app and f.app in ("TCP", "UDP", ""):
            f.app = p.app
        if p.proto in ("TCP", "HTTP", "TLS", "FTP", "TELNET", "SSH") or p.flags:
            fl = p.flags
            f.state = "RESET" if "R" in fl else "CLOSING" if "F" in fl else "SYN_SENT" if fl == "S" else \
                "ESTAB" if "A" in fl and f.state in ("SYN_SENT", "NEW", "ESTAB", "ACTIVE") else f.state
        else:
            f.state = "ACTIVE"

    def _host_touch(self, ip, ts, nbytes, npk, dport, ttl=None):
        if not self.ctx.internal(ip):
            return
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = Host(ip=ip, first_seen=ts, last_seen=ts)
        h.last_seen = max(h.last_seen, ts); h.bytes += nbytes; h.packets += npk
        if ttl and not h.os:                                   # passive guess from the initial TTL (64 Unix, 128 Windows, 255 network gear)
            h.os = "Linux / macOS / Unix" if ttl <= 64 else "Windows" if ttl <= 128 else "Network device"
        if dport and dport < 10000 and dport not in h.services and len(h.services) < 12:
            h.services.append(dport)

    def _host(self, p: Packet):
        self._host_touch(p.src, p.ts, p.length, 1, None, p.ttl)
        if (p.dst in self.hosts or len(self.hosts) < 5000) and (p.flags == "S" or p.proto in ("UDP", "DNS", "HTTP", "TLS")):
            self._host_touch(p.dst, p.ts, 0, 0, p.dport)       # victims are inventoried, but a scan cannot flood the table

    # ---------------------------------------------------------------- alerts
    def _suppressed(self, f) -> bool:
        for sup in self.s.suppress:
            if all(not v or getattr(f, k, None) == v for k, v in sup.items() if k in ("detector", "src", "dst", "name")):
                return True
        return False

    def _pend(self, a: dict):
        self.pending_alerts.append(a)
        if len(self.pending_alerts) > 5000:
            del self.pending_alerts[:2500]

    def _storm_ok(self, detector: str, ts: float) -> bool:
        """At most `storm_incidents` NEW incidents per detector per 10 s (packet time). Excess is counted and summarised."""
        b = self._buckets.setdefault(detector, deque())
        while b and b[0] < ts - 10:
            b.popleft()
        if len(b) >= int(self.s.thresholds.get("storm_incidents", 50)):
            self.storm_dropped[detector] += 1
            if ts - self._storm_note.get(detector, -1e9) > 60 and detector != "Alert storm":
                self._storm_note[detector] = ts
                self.finding(Finding(detector="Alert storm", name=f"Alert storm: {detector} is raising new incidents faster than {self.s.thresholds.get('storm_incidents', 50):.0f} per 10 s",
                                     severity="med", mitre="", src="multiple", dst="", ts=ts, confidence=0.9,
                                     evidence={"detector": detector, "note": "further new incidents are counted, not listed"}))
            return False
        b.append(ts)
        return True

    def _trim(self):
        for d in self.detectors:
            d.trim()
        if len(self.hosts) > 20000:
            for ip in sorted(self.hosts, key=lambda k: self.hosts[k].last_seen)[:5000]:
                del self.hosts[ip]
        if len(self.port_flows) > 20000:
            self.port_flows = Counter(dict(self.port_flows.most_common(2000)))
        if len(self.alert_index) > 20000:
            self.alert_index = {k: v for k, v in self.alert_index.items() if v in self.alerts}
        if len(self._buckets) > 200:
            self._buckets.clear()

    def finding(self, f: Finding, p: Packet | None = None):
        if self._suppressed(f):
            return
        if p is not None:
            p.threat = True
        key = (f.detector, f.src, f.dst, f.name)
        aid = self.alert_index.get(key)
        a = self.alerts.get(aid) if aid else None
        if a and a["status"] not in ("Resolved", "False positive") and f.ts - a["last"] < 300:
            a["last"] = f.ts
            a["count"] = a["count"] + f.count if f.incremental else max(a["count"], f.count)
            a["evidence"].update(f.evidence)
            self.dirty.add(a["id"]); self._pend(a)
            return
        if f.detector != "Alert storm" and not self._storm_ok(f.detector, f.ts):
            return
        asset = max([self.s.critical_assets.get(ip, 1.0) for ip in (f.src, f.dst)])
        intel = 1.25 if (f.evidence.get("feed") or self.intel.any_ip(f.src, f.dst)) else 1.0
        sc, band = scoring.score(f.severity, asset, intel, f.confidence)
        self.alert_no += 1
        a = dict(id=f"LW-{self.alert_no:05d}", ts=f.ts, last=f.ts, severity=band, name=f.name, detector=f.detector,
                 source="LayerWatch", src=f.src, dst=f.dst, mitre=f.mitre, count=f.count, status="New", score=sc,
                 confidence=f.confidence, community_id=f.community_id, assignee="",
                 evidence={**f.evidence, "rule_severity": f.severity, "asset_factor": asset, "intel_factor": intel})
        self._register(a, key)

    def add_external_alert(self, al: Alert):
        """Suricata / Zeek / Elastic alerts go through the same scoring, dedupe and storage."""
        key = (al.detector, al.src, al.dst, al.name)
        aid = self.alert_index.get(key)
        a = self.alerts.get(aid) if aid else None
        if a and a["status"] not in ("Resolved", "False positive") and al.ts - a["last"] < 300:
            a["last"] = al.ts; a["count"] += al.count
            self.dirty.add(a["id"]); self._pend(a)
            return
        if not self._storm_ok(al.detector, al.ts):
            return
        asset = max([self.s.critical_assets.get(ip, 1.0) for ip in (al.src, al.dst)])
        sc, band = scoring.score(al.severity, asset, 1.25 if self.intel.any_ip(al.src, al.dst) else 1.0, al.confidence)
        self.alert_no += 1
        a = al.model_dump()
        a.update(id=f"LW-{self.alert_no:05d}", severity=band, score=sc, last=al.ts)
        a["evidence"]["rule_severity"] = al.severity
        self._register(a, key)

    def _register(self, a: dict, key):
        self.alerts[a["id"]] = a
        self.alert_index[key] = a["id"]
        self.dirty.add(a["id"]); self._pend(a)
        self.minute[3] += 1
        self.events.append(("Alert", a["ts"], a["src"], a["dst"], a["name"], a["mitre"]))
        fl = self.flows.get(a["community_id"])
        if fl:
            fl.risk = max(fl.risk, a["score"])
        for ip in (a["src"], a["dst"]):
            if ip in self.hosts:
                self.hosts[ip].risk = max(self.hosts[ip].risk, a["score"])
        if SEV_RANK[a["severity"]] >= SEV_RANK.get(self.s.notify_min_severity, 3):
            self.notify_queue.append(a)
        if len(self.alerts) > 5000:
            for k in sorted(self.alerts, key=lambda k: self.alerts[k]["last"])[:500]:
                self.alerts.pop(k, None)
            self.alert_index = {k: v for k, v in self.alert_index.items() if v in self.alerts}

    def update_alert(self, aid: str, user: str, status=None, assignee=None):
        a = self.alerts.get(aid) or self.store.get_alert(aid)
        if not a:
            return None
        if status:
            a["status"] = status
        if assignee is not None:
            a["assignee"] = assignee
        self.alerts[aid] = a
        self.store.upsert_alert(a)
        self.store.audit(user, "alert.update", f"{aid} status={status} assignee={assignee}")
        self._pend(a)
        return a

    def ref_time(self) -> float:
        """Sensor clock: latest packet time (so replayed captures with old timestamps still show in time windows)."""
        return max(self.now, time.time() - 86400 * 3650) if self.now else time.time()

    def open_alerts(self):
        return [a for a in self.alerts.values() if a["status"] in ("New", "Investigating")]

    # ---------------------------------------------------------------- maintenance
    def gc(self):
        now = self.now
        for d in self.detectors:
            try:
                d.gc(now)
            except Exception:
                pass
        self.rules.maybe_reload()
        stale = [k for k, f in self.flows.items() if now - f.last > 180]
        for k in stale:
            f = self.flows.pop(k)
            if self.ml:
                self.ml.observe(f, self)
        # host risk follows open alerts, decaying when nothing is open
        risk: dict[str, int] = {}
        for a in self.open_alerts():
            for ip in (a["src"], a["dst"]):
                risk[ip] = max(risk.get(ip, 0), a["score"])
        for ip, h in self.hosts.items():
            h.risk = risk.get(ip, int(h.risk * 0.5))

    def flush_store(self):
        for aid in list(self.dirty)[:300]:
            self.dirty.discard(aid)
            a = self.alerts.get(aid)
            if a:
                self.store.upsert_alert(a)

    # ---------------------------------------------------------------- async loops
    async def start(self):
        self._tasks = [asyncio.create_task(self._metrics_loop()), asyncio.create_task(self._broadcast_loop()),
                       asyncio.create_task(self._scheduler_loop())]

    async def stop(self):
        await self.stop_source()
        for t in self._tasks:
            t.cancel()
        self.flush_store()
        if self.rolling:
            self.rolling.close()

    async def _metrics_loop(self):
        n = 0
        while True:
            await asyncio.sleep(1)
            pk, by = self.sec
            self.sec = [0, 0]
            sev = Counter(a["severity"] for a in self.open_alerts())
            rec = {"ts": int(time.time()), "pps": pk, "bps": by * 8, "flows": len(self.flows),
                   "open_alerts": sum(sev.values()), "sev": dict(sev), "drops": self.sampled_out,
                   "ws_dropped": sum(s.dropped for s in self.subs)}
            self.series.append(rec)
            m = int(time.time() // 60)
            if self.minute[0] != m:
                if self.minute[0]:
                    self.store.add_rollup(self.minute[0], self.minute[1], self.minute[2], self.minute[3])
                self.minute = [m, 0, 0, 0]
            self.minute[1] += pk; self.minute[2] += by
            self.flush_store()
            self.publish({"t": "metrics", "d": rec})
            n += 1
            if n % 3600 == 0:
                self.store.prune_alerts(time.time() - self.s.retention_days * 86400)
            if self.notify_queue:
                from .notify import send
                q, self.notify_queue = self.notify_queue, []
                for a in q[:10]:
                    asyncio.create_task(send(self.s, a))

    async def _scheduler_loop(self):
        from .scheduler import run_due
        while True:
            await asyncio.sleep(30)
            try:
                await run_due(self)
            except Exception:
                log.exception("scheduler failed")

    def history(self, rng: str, points: int = 60) -> dict:
        """Average packets/s per bucket: 5m from per-second data, longer ranges from per-minute rollups."""
        now = time.time()
        if rng == "5m":
            s = list(self.series)[-300:]
            step = 5
            vals = [sum(x["pps"] for x in s[i:i + step]) / max(1, len(s[i:i + step])) for i in range(0, len(s), step)]
            vals = ([0.0] * (points - len(vals)) + vals)[-points:]
            return {"range": rng, "step_s": step, "points": [{"t": now - (points - 1 - i) * step, "pps": round(v)} for i, v in enumerate(vals)]}
        minutes = {"1h": 60, "24h": 1440, "7d": 10080}[rng]
        mnow = int(now // 60)
        rows = {r["minute"]: r for r in self.store.rollups(mnow - minutes)}
        if self.minute[0] and self.minute[0] >= mnow - minutes:
            cur = rows.setdefault(self.minute[0], {"minute": self.minute[0], "packets": 0, "bytes": 0, "alerts": 0})
            cur["packets"] = max(cur["packets"], self.minute[1])
        per = max(1, -(-minutes // points))
        out = []
        for i in range(points):
            lo = mnow - minutes + i * per
            pk = sum(rows[m]["packets"] for m in range(lo, lo + per) if m in rows)
            al = sum(rows[m]["alerts"] for m in range(lo, lo + per) if m in rows)
            out.append({"t": lo * 60, "pps": round(pk / (per * 60)), "alerts": al})
        return {"range": rng, "step_s": per * 60, "points": out}

    async def _broadcast_loop(self):
        while True:
            await asyncio.sleep(0.2)
            if self.pending_packets:
                pk = list(self.pending_packets); self.pending_packets.clear()
                if len(pk) > 150:                      # back-pressure: sample, and count what we skipped
                    step = len(pk) / 150
                    self.sampled_out += len(pk) - 150
                    pk = [pk[int(i * step)] for i in range(150)]
                self.publish({"t": "packets", "d": [p.wire() for p in pk]})
            if self.pending_alerts:
                seen, out = set(), []
                for a in self.pending_alerts:
                    if a["id"] not in seen:
                        seen.add(a["id"]); out.append(a)
                self.pending_alerts.clear()
                self.publish({"t": "alerts", "d": out[:100]})

    def publish(self, msg: dict):
        for s in list(self.subs):
            if s.q.full():
                try:
                    s.q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                s.dropped += 1
            s.q.put_nowait(msg)

    def subscribe(self) -> Sub:
        s = Sub(); self.subs.add(s); return s

    # ---------------------------------------------------------------- sources
    async def set_source(self, source):
        await self.stop_source()
        self.source, self.warning = source, ""
        self.source_task = asyncio.create_task(self._run_source(source))

    async def stop_source(self):
        if self.source_task:
            self.source_task.cancel()
            try:
                await self.source_task
            except (asyncio.CancelledError, Exception):
                pass
        self.source_task = None

    async def _run_source(self, src):
        try:
            await src.run(self)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            self.warning = f"{src.label} unavailable: {e}. Falling back to demo traffic."
            log.warning(self.warning)
            from .sources.simulator import Simulator
            fallback = Simulator()
            self.source = fallback
            self.source_task = asyncio.create_task(fallback.run(self))

    # ---------------------------------------------------------------- views
    def top_talkers(self, n=5):
        return sorted(self.hosts.values(), key=lambda h: -h.bytes)[:n]
