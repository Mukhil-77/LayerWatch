"""Security Onion adapters: tail Suricata EVE JSON and Zeek JSON logs.

VERIFY ON YOUR BOX (docs.securityonion.net/en/3): Zeek logs in /nsm/zeek/logs/current/, Suricata EVE under
/nsm/suricata/ (SO 3 may rotate timestamped eve-*.json files). Handles rotation, truncation, restarts and
unreadable files (reported in status, never fatal).
"""
import asyncio, glob, json, os, time
from datetime import datetime
from .base import Source
from ..community_id import community_id
from ..hub import SourceError
from ..schemas import Alert, Flow

SEV = {1: "high", 2: "med", 3: "low"}


class JsonTailer:
    def __init__(self, pattern: str, from_start: bool = False):
        self.pattern, self.from_start, self.state = pattern, from_start, {}
        self.first, self.errors, self.bad_lines, self.lines = True, [], 0, 0

    def poll(self) -> list[dict]:
        out, self.errors = [], []
        files = sorted(glob.glob(self.pattern))
        for f in files:
            try:
                st = os.stat(f)
                ent = self.state.get(f)
                if ent is None:
                    off = 0 if (self.from_start or not self.first) else st.st_size
                else:
                    ino, off = ent
                    if st.st_ino != ino or st.st_size < off:      # rotated or truncated
                        off = 0
                if st.st_size > off:
                    with open(f, "rb") as fh:
                        fh.seek(off)
                        chunk = fh.read(8_000_000)
                    cut = chunk.rfind(b"\n") + 1                   # only whole lines
                    for ln in chunk[:cut].splitlines():
                        try:
                            out.append(json.loads(ln)); self.lines += 1
                        except ValueError:
                            self.bad_lines += 1
                    off += cut
                self.state[f] = (st.st_ino, off)
            except PermissionError:
                self.errors.append(f"permission denied: {f}. Grant read access to /nsm (see docs/SECURITY_ONION.md)")
            except FileNotFoundError:
                self.state.pop(f, None)
        for f in set(self.state) - set(files):
            self.state.pop(f, None)
        self.first = False
        return out


def iso_ts(s: str) -> float:
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def map_eve(r: dict):
    t = r.get("event_type")
    src, dst = r.get("src_ip", ""), r.get("dest_ip", "")
    try:
        ts = iso_ts(r["timestamp"])
    except Exception:
        ts = time.time()
    cid = r.get("community_id", "")
    if t == "alert":
        a = r.get("alert", {})
        md = a.get("metadata", {}) or {}
        mitre = (md.get("mitre_technique_id") or [""])[0] if isinstance(md.get("mitre_technique_id"), list) else ""
        return Alert(ts=ts, last=ts, severity=SEV.get(a.get("severity", 2), "med"), name=a.get("signature", "Suricata alert"),
                     detector="Suricata", source="Suricata", src=src, dst=dst, mitre=mitre, community_id=cid,
                     evidence={"sid": a.get("signature_id"), "category": a.get("category"), "app_proto": r.get("app_proto"),
                               "dest_port": r.get("dest_port")}, confidence=0.9)
    if t == "flow":
        f = r.get("flow", {})
        proto = r.get("proto", "").upper()
        cid = cid or community_id(src, dst, r.get("src_port"), r.get("dest_port"), proto)
        return Flow(id=cid, src=src, dst=dst, sport=r.get("src_port"), dport=r.get("dest_port"), proto=proto,
                    app=(r.get("app_proto") or proto).upper(), state=(f.get("state") or "ACTIVE").upper(),
                    packets=f.get("pkts_toserver", 0) + f.get("pkts_toclient", 0),
                    bytes=f.get("bytes_toserver", 0) + f.get("bytes_toclient", 0),
                    first=ts, last=ts)
    if t == "dns":
        d = r.get("dns", {})
        return ("DNS", ts, src, dst, f"{d.get('type', '')} {d.get('rrtype', '')} {d.get('rrname', '')}".strip(), "")
    if t == "http":
        h = r.get("http", {})
        return ("HTTP", ts, src, dst, f"{h.get('http_method', '')} {h.get('hostname', '')}{h.get('url', '')}"[:140], "")
    if t == "tls":
        return ("TLS", ts, src, dst, f"{r.get('tls', {}).get('version', '')} {r.get('tls', {}).get('sni', '')}", "")
    return None


def map_zeek(kind: str, r: dict):
    ts = float(r.get("ts", time.time()))
    src, dst = r.get("id.orig_h", ""), r.get("id.resp_h", "")
    if kind == "conn":
        proto = str(r.get("proto", "")).upper()
        sp, dp = r.get("id.orig_p"), r.get("id.resp_p")
        cid = r.get("community_id") or community_id(src, dst, sp, dp, proto)
        return Flow(id=cid, src=src, dst=dst, sport=sp, dport=dp, proto=proto, app=str(r.get("service") or proto).upper(),
                    state=str(r.get("conn_state", "")), packets=(r.get("orig_pkts") or 0) + (r.get("resp_pkts") or 0),
                    bytes=(r.get("orig_ip_bytes") or 0) + (r.get("resp_ip_bytes") or 0), first=ts, last=ts + (r.get("duration") or 0))
    if kind == "dns":
        return ("DNS", ts, src, dst, f"{r.get('qtype_name', '')} {r.get('query', '')} {r.get('rcode_name', '')}", "")
    if kind == "http":
        return ("HTTP", ts, src, dst, f"{r.get('method', '')} {r.get('host', '')}{r.get('uri', '')}"[:140], "")
    if kind == "ssl":
        return ("TLS", ts, src, dst, f"{r.get('version', '')} {r.get('server_name', '')}", "")
    if kind == "notice":
        return Alert(ts=ts, last=ts, severity="med", name=f"Zeek notice: {r.get('note', '')}", detector="Zeek notice",
                     source="Zeek", src=r.get("src") or src, dst=r.get("dst") or dst, community_id=r.get("community_id", ""),
                     evidence={"msg": r.get("msg", ""), "sub": r.get("sub", "")}, confidence=0.8)
    return None


class SecurityOnionSource(Source):
    kind = "securityonion"
    label = "Security Onion (Suricata EVE + Zeek)"

    def __init__(self, eve_glob: str, zeek_dir: str, from_start: bool = False):
        self.eve = JsonTailer(eve_glob, from_start)
        self.zeek = {k: JsonTailer(os.path.join(zeek_dir, f"{k}.log"), from_start) for k in ("conn", "dns", "http", "ssl", "notice")}
        self.eve_glob, self.zeek_dir, self.counts, self.last = eve_glob, zeek_dir, {"eve": 0, "zeek": 0}, 0.0

    async def run(self, hub):
        if not (os.path.isdir(os.path.dirname(self.eve_glob) or ".") or os.path.isdir(self.zeek_dir)):
            raise SourceError(f"Security Onion data not found ({self.eve_glob}, {self.zeek_dir})")
        while True:
            for rec in await asyncio.to_thread(self.eve.poll):
                m = map_eve(rec)
                if m is not None:
                    hub.push(m); self.counts["eve"] += 1; self.last = time.time()
            for kind, tl in self.zeek.items():
                for rec in await asyncio.to_thread(tl.poll):
                    m = map_zeek(kind, rec)
                    if m is not None:
                        hub.push(m); self.counts["zeek"] += 1; self.last = time.time()
            await asyncio.sleep(0.5)

    def status(self):
        errs = list(self.eve.errors) + [e for t in self.zeek.values() for e in t.errors]
        return {"kind": self.kind, "label": self.label, "events": self.counts, "errors": errs,
                "bad_lines": self.eve.bad_lines + sum(t.bad_lines for t in self.zeek.values()),
                "last_event_age_s": round(time.time() - self.last, 1) if self.last else None}
