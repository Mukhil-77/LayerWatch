"""Behavioural / statistical detectors (sliding windows over packet time)."""
import math, re
from collections import Counter, defaultdict, deque
from urllib.parse import unquote_plus
from .base import Detector, prune

SERVICES = {22: "SSH", 21: "FTP", 23: "Telnet", 3389: "RDP", 445: "SMB", 5900: "VNC", 3306: "MySQL", 5432: "PostgreSQL"}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


class PortScan(Detector):
    bounded = ("v", "h", "slow")
    name = "Port scan"; mitre = "T1046"
    description = "SYN / FIN / NULL / Xmas probes: many ports on one host (vertical) or one port on many hosts (sweep)."

    def __init__(self):
        super().__init__()
        self.v = defaultdict(deque); self.h = defaultdict(deque); self.slow = defaultdict(dict)

    def on_packet(self, p, ctx):
        if p.proto != "TCP" or p.src in ctx.s.trusted_sources:
            return []
        fl = p.flags
        kind = "SYN" if fl == "S" else "NULL" if fl == "" else "FIN" if fl == "F" else \
            "Xmas" if ("F" in fl and "P" in fl and "U" in fl and "A" not in fl) else None
        if not kind:
            return []
        w, now, out = ctx.th("scan_window"), p.ts, []
        dq = self.v[(p.src, p.dst)]; dq.append((now, p.dport)); prune(dq, now, w)
        ports = {d for _, d in dq}
        if len(ports) >= ctx.th("scan_ports") and self.rl(("v", p.src, p.dst), now, 2):
            out.append(self.f(p, f"{kind} port scan", "high", count=len(dq), confidence=0.9,
                              evidence={"distinct_ports": len(ports), "window_s": w, "probe_type": kind}))
        sd = self.slow[(p.src, p.dst)]; sd[p.dport] = now                 # long window: catches scans slower than the fast window
        slow_need = max(ctx.th("slow_scan_ports"), ctx.th("scan_ports"))          # never below the fast threshold the operator chose
        if len(sd) >= slow_need and len(ports) < ctx.th("scan_ports"):
            for k in [k for k, t in sd.items() if t < now - ctx.th("slow_scan_window")]:
                del sd[k]
            fast_last = self._rl.get(("v", p.src, p.dst))                         # already reported by the fast tier? then stay quiet
            if len(sd) >= slow_need and (fast_last is None or now - fast_last > ctx.th("slow_scan_window")) \
                    and self.rl(("slow", p.src, p.dst), now, 60):
                out.append(self.f(p, f"{kind} slow port scan", "high", count=len(sd), confidence=0.8,
                                  evidence={"distinct_ports": len(sd), "window_s": ctx.th("slow_scan_window"), "probe_type": kind}))
        hq = self.h[p.src]; hq.append((now, p.dst)); prune(hq, now, w)
        hosts = {d for _, d in hq}
        if len(hosts) >= ctx.th("sweep_hosts") and self.rl(("h", p.src), now, 2):
            out.append(self.f(p, f"{kind} host sweep", "med", dst=f"{len(hosts)} hosts", count=len(hq), confidence=0.85,
                              evidence={"distinct_hosts": len(hosts), "window_s": w}))
        return out

    def gc(self, now):
        super().gc(now)
        for d in (self.v, self.h):
            for k in [k for k, q in d.items() if not q or q[-1][0] < now - 60]:
                del d[k]


class BruteForce(Detector):
    bounded = ("c", "sl", "dist")
    name = "Brute force"; mitre = "T1110"
    description = "Repeated new connections to SSH/FTP/Telnet/RDP/SMB (fast, low-and-slow, and distributed), and repeated HTTP login POSTs."

    def __init__(self):
        super().__init__()
        self.c = defaultdict(deque); self.sl = defaultdict(deque); self.dist = defaultdict(deque)

    def on_packet(self, p, ctx):
        if p.src in ctx.s.trusted_sources:
            return []
        key = None
        if p.proto == "TCP" and p.flags == "S" and p.dport in SERVICES:
            key, svc = (p.src, p.dst, p.dport), SERVICES[p.dport]
        elif p.proto == "HTTP" and p.meta.get("http_method") == "POST" and \
                re.search(r"login|signin|wp-login|auth", p.meta.get("http_uri", ""), re.I):
            key, svc = (p.src, p.dst, "http"), "HTTP login"
        if not key:
            return []
        out = []
        mult = {445: 5, 3306: 3, 5432: 3}.get(p.dport, 1)             # chatty protocols reconnect legitimately
        dq = self.c[key]; dq.append((p.ts, 1)); prune(dq, p.ts, ctx.th("brute_window"))
        n = len(dq); need = ctx.th("brute_attempts") * mult
        if n >= need and self.rl(key, p.ts, 3):
            sev = "crit" if n >= need * 10 else "high"
            out.append(self.f(p, f"{svc} brute force", sev, count=n, confidence=0.9,
                              evidence={"service": svc, "attempts_in_window": n, "window_s": ctx.th("brute_window")}))
        if key[2] != "http":
            sl = self.sl[key]; sl.append((p.ts, 1)); prune(sl, p.ts, 3600)        # low-and-slow: below the per-minute rate, steady over an hour
            if n < need and len(sl) >= ctx.th("brute_slow_attempts") * mult and self.rl(("slow",) + key, p.ts, 60):
                out.append(self.f(p, f"{svc} low-and-slow brute force", "high", count=len(sl), confidence=0.75,
                                  evidence={"service": svc, "attempts_in_hour": len(sl)}))
            dd = self.dist[(p.dst, p.dport)]; dd.append((p.ts, p.src)); prune(dd, p.ts, 300)   # distributed: many sources, few attempts each
            srcs = {s for _, s in dd}
            if len(srcs) >= ctx.th("brute_dist_sources") and len(dd) >= ctx.th("brute_dist_attempts") * mult and self.rl(("dist", p.dst, p.dport), p.ts, 30):
                out.append(self.f(p, f"Distributed {svc} brute force", "high", src=f"{len(srcs)} sources", count=len(dd), confidence=0.7,
                                  evidence={"service": svc, "distinct_sources": len(srcs), "attempts_5min": len(dd)}))
        return out

    def gc(self, now):
        super().gc(now)
        for d, ttl in ((self.c, 120), (self.sl, 3700), (self.dist, 400)):
            for k in [k for k, q in d.items() if not q or q[-1][0] < now - ttl]:
                del d[k]


class Flood(Detector):
    bounded = ("q", "qs", "syn_flows")
    name = "DoS / flood"; mitre = "T1498"
    description = "SYN, UDP and ICMP floods, Smurf-style reply floods, DNS amplification, Land attack."

    def __init__(self):
        super().__init__()
        self.q = defaultdict(deque); self.qs = {}; self.syn_flows = {}

    def _add(self, key, p, val, w):
        dq = self.q[key]; dq.append((p.ts, val)); prune(dq, p.ts, w); return dq

    def on_packet(self, p, ctx):
        out, w = [], ctx.th("flood_window")
        if p.proto == "TCP" and p.src == p.dst and p.sport == p.dport and "S" in p.flags and self.rl(("land", p.src), p.ts, 30):
            out.append(self.f(p, "Land attack (src = dst, same port)", "high", evidence={"port": p.sport}))
        if p.proto == "TCP" and p.flags == "A" and not p.payload:           # a client completing the handshake
            if self.syn_flows.pop((p.src, p.sport, p.dst, p.dport), None) is not None:
                self._add(("done", p.dst), p, 1, w)
        if p.proto == "TCP" and p.flags == "S":
            self.syn_flows[(p.src, p.sport, p.dst, p.dport)] = p.ts
            dq = self._add(("syn", p.dst), p, (p.src, p.dport), w)
            ports = {v[1] for _, v in dq}
            if len(dq) >= ctx.th("syn_flood") and len(ports) <= 3 and self.rl(("syn", p.dst), p.ts, 3):
                done = self.q.get(("done", p.dst))
                if done:
                    prune(done, p.ts, w)
                ratio = len(done) / len(dq) if done else 0.0
                srcs = len({v[0] for _, v in dq})
                if ratio >= 0.5:                                            # most clients finish the handshake: a crowd, not a half-open flood
                    out.append(self.f(p, "High SYN rate with completed handshakes (flash crowd or connection flood)", "low", src=f"{srcs} sources",
                                      count=len(dq), confidence=0.6, evidence={"syn_in_window": len(dq), "handshake_completion": round(ratio, 2)}))
                else:
                    out.append(self.f(p, "SYN flood", "crit", src=f"{srcs} sources", count=len(dq),
                                      evidence={"syn_in_window": len(dq), "window_s": w, "sources": srcs, "handshake_completion": round(ratio, 2)}))
        elif p.proto == "UDP":
            dq = self._add(("udp", p.dst), p, 1, w)
            if len(dq) >= ctx.th("udp_flood") and self.rl(("udp", p.dst), p.ts, 3):
                out.append(self.f(p, "UDP flood", "high", count=len(dq), evidence={"packets_in_window": len(dq)}))
        elif p.proto == "ICMP":
            if p.sport == 8:
                dq = self._add(("icmp", p.dst), p, 1, w)
                if len(dq) >= ctx.th("icmp_flood") and self.rl(("icmp", p.dst), p.ts, 3):
                    out.append(self.f(p, "ICMP flood", "high", count=len(dq), evidence={"echo_requests": len(dq)}))
            elif p.sport == 0:
                dq = self._add(("smurf", p.dst), p, p.src, w)
                srcs = {v for _, v in dq}
                if len(srcs) >= 20 and self.rl(("smurf", p.dst), p.ts, 5):
                    out.append(self.f(p, "Smurf-style ICMP reply flood", "high", src=f"{len(srcs)} sources",
                                      count=len(dq), mitre="T1498.001", evidence={"reply_sources": len(srcs)}))
        elif p.proto == "DNS" and p.meta.get("dns_q") and not p.meta.get("dns_resp"):
            self.qs[(p.src, p.meta["dns_q"])] = p.ts                           # remember what each client asked for
        elif p.proto == "DNS" and p.meta.get("dns_resp") and p.meta.get("dns_len", 0) >= 400:
            asked = self.qs.get((p.dst, p.meta.get("dns_q")))
            if asked is not None and p.ts - asked <= 10:                        # a large answer to a question the client really asked
                return out
            dq = self._add(("amp", p.dst), p, 1, 10)
            if len(dq) >= ctx.th("amp_resp") and self.rl(("amp", p.dst), p.ts, 5):
                out.append(self.f(p, "DNS amplification", "high", mitre="T1498.002", count=len(dq),
                                  evidence={"large_responses": len(dq)}))
        return out


class DnsAnomaly(Detector):
    bounded = ("hits", "txt", "uniq")
    name = "DNS anomaly"; mitre = "T1071.004"
    description = "Tunnelling / DGA-like high-entropy labels and abnormal TXT/NULL volume."

    def __init__(self):
        super().__init__()
        self.hits = defaultdict(deque); self.txt = defaultdict(deque); self.uniq = defaultdict(deque)

    def on_packet(self, p, ctx):
        q = p.meta.get("dns_q")
        if not q or p.meta.get("dns_resp"):
            return []
        out = []
        labels = q.rstrip(".").split(".")
        label, dom = labels[0], ".".join(labels[-2:])
        if len(label) >= ctx.th("dns_min_label") and entropy(label) >= ctx.th("dns_entropy"):
            dq = self.hits[(p.src, dom)]; dq.append((p.ts, 1)); prune(dq, p.ts, 60)
            if len(dq) >= ctx.th("dns_hits") and self.rl(("t", p.src, dom), p.ts, 5):
                out.append(self.f(p, "DNS tunnelling / DGA-like queries", "high", count=len(dq), confidence=0.9,
                                  dst=dom, evidence={"domain": dom, "queries_in_60s": len(dq),
                                                     "entropy": round(entropy(label), 2), "sample": q[:80]}))
        if p.src not in ctx.s.trusted_sources:
            uq = self.uniq[(p.src, dom)]; uq.append((p.ts, label)); prune(uq, p.ts, 60)
            n_unique = len({lb for _, lb in uq})
            if n_unique >= ctx.th("dns_unique_per_min") and len(self.hits.get((p.src, dom), ())) < ctx.th("dns_hits") and self.rl(("u", p.src, dom), p.ts, 30):
                out.append(self.f(p, "High unique-subdomain rate (possible DNS tunnelling)", "med", dst=dom, count=n_unique, confidence=0.6,
                                  evidence={"domain": dom, "unique_subdomains_per_min": n_unique, "sample": q[:80]}))
        if p.meta.get("dns_type") in (16, 10):
            dq = self.txt[p.src]; dq.append((p.ts, 1)); prune(dq, p.ts, 60)
            if len(dq) >= ctx.th("dns_txt_per_min") and self.rl(("x", p.src), p.ts, 10):
                out.append(self.f(p, "Abnormal DNS TXT/NULL volume", "med", count=len(dq), confidence=0.7,
                                  evidence={"txt_queries_per_min": len(dq)}))
        return out


class Beacon(Detector):
    bounded = ("t",)
    name = "Beaconing"; mitre = "T1071"
    description = "Periodic outbound connections with low jitter (timing regularity)."

    def __init__(self):
        super().__init__()
        self.t = defaultdict(lambda: deque(maxlen=30))

    def on_packet(self, p, ctx):
        new = (p.proto == "TCP" and p.flags == "S") or (p.proto == "UDP" and p.dport not in (53, 123, 67, 68, 137, 5353))
        if not new or p.dport in (53, 123) or not ctx.internal(p.src) or ctx.internal(p.dst):
            return []
        key = (p.src, p.dst, p.dport)
        dq = self.t[key]
        if dq and p.ts - dq[-1] < 0.5:      # same burst
            return []
        dq.append(p.ts)
        if len(dq) < ctx.th("beacon_events"):
            return []
        ts = list(dq)
        iv = [b - a for a, b in zip(ts, ts[1:], strict=False)]
        m = sum(iv) / len(iv)
        sd = math.sqrt(sum((x - m) ** 2 for x in iv) / len(iv))
        if ctx.th("beacon_min_interval") <= m <= 3600 and sd / m <= ctx.th("beacon_jitter") and self.rl(key, p.ts, 120):
            return [self.f(p, "Beaconing: periodic outbound connections", "med", count=len(dq), confidence=min(0.95, 1 - sd / m),
                           evidence={"mean_interval_s": round(m, 2), "stdev_s": round(sd, 2), "events": len(dq), "port": p.dport})]
        return []

    def gc(self, now):
        super().gc(now)
        for k in [k for k, q in self.t.items() if q and q[-1] < now - 900]:
            del self.t[k]


class Exfil(Detector):
    bounded = ("b",)
    name = "Exfiltration"; mitre = "T1048"
    description = "Large outbound volume from an internal host to an external host in a sliding window."

    def __init__(self):
        super().__init__()
        self.b = defaultdict(deque)   # (src,dst) -> [sec, bytes] buckets
        self.sum = defaultdict(int)

    def on_packet(self, p, ctx):
        if p.proto not in ("TCP", "UDP", "TLS", "HTTP") or not ctx.internal(p.src) or ctx.internal(p.dst):
            return []
        key, sec, w = (p.src, p.dst), int(p.ts), ctx.th("exfil_window")
        dq = self.b[key]
        if dq and dq[-1][0] == sec:
            dq[-1][1] += p.length
        else:
            dq.append([sec, p.length])
        self.sum[key] += p.length
        while dq and dq[0][0] < sec - w:
            self.sum[key] -= dq.popleft()[1]
        limit = ctx.th("exfil_mb") * 1e6
        if self.sum[key] >= limit and self.rl(key, p.ts, 30):
            mb = self.sum[key] / 1e6
            return [self.f(p, "Large outbound transfer to external host", "crit" if mb >= 5 * ctx.th("exfil_mb") else "high",
                           count=1, confidence=0.75, evidence={"mb_out": round(mb, 1), "window_s": w})]
        return []

    def trim(self):
        super().trim()
        for k in [k for k in self.sum if k not in self.b]:            # keep byte sums consistent with the windows
            del self.sum[k]

    def gc(self, now):
        super().gc(now)
        for k in [k for k, q in self.b.items() if not q or q[-1][0] < now - 600]:
            self.sum.pop(k, None); del self.b[k]


class ArpDetector(Detector):
    bounded = ("table", "req", "grat")
    name = "ARP anomaly"; mitre = "T1557.002"
    description = "IP-to-MAC changes (spoofing), gratuitous ARP bursts and ARP sweeps."

    def __init__(self):
        super().__init__()
        self.table = {}; self.req = defaultdict(deque); self.grat = defaultdict(deque)

    def on_packet(self, p, ctx):
        if p.proto != "ARP":
            return []
        m, out = p.meta, []
        op, spa, sha, tpa = m["arp_op"], m["arp_spa"], m["arp_sha"], m["arp_tpa"]
        known = self.table.get(spa)
        if known and known != sha and self.rl(("spoof", spa, sha), p.ts, 30):
            out.append(self.f(p, f"ARP spoofing: {spa} changed MAC", "high", src=sha, dst=spa, confidence=0.85,
                              evidence={"ip": spa, "old_mac": known, "new_mac": sha}))
        if op == 2 or spa == tpa:
            self.table.setdefault(spa, sha) if not known else None
        if spa == tpa:
            dq = self.grat[sha]; dq.append((p.ts, 1)); prune(dq, p.ts, 60)
            if len(dq) >= ctx.th("arp_gratuitous") and self.rl(("g", sha), p.ts, 30):
                out.append(self.f(p, "Gratuitous ARP burst", "med", src=sha, count=len(dq)))
        if op == 1:
            dq = self.req[sha]; dq.append((p.ts, tpa)); prune(dq, p.ts, 10)
            if len({t for _, t in dq}) >= ctx.th("arp_sweep") and self.rl(("sw", sha), p.ts, 10):
                out.append(self.f(p, "ARP sweep", "med", mitre="T1046", src=spa, dst="LAN", count=len(dq)))
        return out


class Cleartext(Detector):
    name = "Cleartext credentials"; mitre = "T1040"
    description = "FTP / POP3 / IMAP / Telnet logins and HTTP Basic auth on the wire. Secrets are never stored."

    def on_packet(self, p, ctx):
        proto = p.meta.get("cleartext") or ("HTTP Basic" if p.meta.get("http_auth") == "basic" else None)
        if not proto:
            return []
        return [self.f(p, f"Cleartext credentials ({proto})", "med", incremental=True, confidence=0.9,
                       evidence={"protocol": proto, "note": "credential value masked and not stored"})]


_WEB = [
    ("SQL injection attempt", "T1190", "high", re.compile(r"(union\s+select|\bor\s+1\s*=\s*1|'\s*or\s*'|sleep\(\d|information_schema|benchmark\(|;\s*drop\s+table)", re.I)),
    ("Cross-site scripting attempt", "T1190", "med", re.compile(r"(<script|onerror\s*=|onload\s*=|javascript:)", re.I)),
    ("Path traversal / LFI", "T1190", "high", re.compile(r"(\.\./\.\./|/etc/passwd|/etc/shadow|\.\.\\\.\.\\|boot\.ini)", re.I)),
    ("Command injection", "T1059", "high", re.compile(r"(;|\|\||&&|\|)\s*(cat|ls|id|whoami|nc|ncat|wget|curl|bash|sh)\b", re.I)),
    ("Log4Shell-style JNDI lookup", "T1190", "crit", re.compile(r"\$\{(jndi|\$\{|lower|upper)", re.I)),
    ("Web shell access", "T1505.003", "high", re.compile(r"(c99\.php|r57\.php|\.php\?cmd=|eval\(\$_(get|post|request))", re.I)),
]
_SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wfuzz|acunetix|nessus|zgrab)", re.I)


def _normalise(text: str) -> str:
    """Undo common evasions: repeated URL-encoding and /**/ comments used as whitespace."""
    for _ in range(3):
        d = unquote_plus(text)
        if d == text:
            break
        text = d
    return re.sub(r"/\*.*?\*/", " ", text)


class WebAttack(Detector):
    name = "Web attack"; mitre = "T1190"
    description = "SQLi, XSS, traversal/LFI, command injection, Log4Shell, web shells, scanner user-agents."

    def on_packet(self, p, ctx):
        if p.proto != "HTTP":
            return []
        m = p.meta
        text = _normalise((m.get("http_uri", "") + " " + m.get("http_body", "") + " " + m.get("http_hdrs", ""))[:2000])
        out = []
        for name, mitre, sev, rx in _WEB:
            if rx.search(text):
                out.append(self.f(p, name, sev, mitre=mitre, incremental=True, confidence=0.85,
                                  evidence={"uri": m.get("http_uri", "")[:200], "ua": m.get("http_ua", "")}))
        ua = m.get("http_ua", "")
        if _SCANNER_UA.search(ua):
            out.append(self.f(p, "Web scanner user-agent", "med", mitre="T1595", incremental=True, evidence={"ua": ua}))
        return out


class TlsWeak(Detector):
    name = "TLS weakness"; mitre = "T1573"
    description = "ClientHello with SSL 3.0 / TLS 1.0 / TLS 1.1."

    def on_packet(self, p, ctx):
        v = p.meta.get("tls_version")
        if v and v < 0x0303 and self.rl((p.src, p.dst), p.ts, 60):
            name = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}.get(v, hex(v))
            return [self.f(p, f"Deprecated {name} negotiated", "low", evidence={"version": name, "sni": p.meta.get("sni", "")})]
        return []


class PacketAnomaly(Detector):
    bounded = ("fr", "frags")
    name = "Packet anomaly"; mitre = "T1595"
    description = "Invalid TCP flag combinations and excessive IP fragmentation."

    def __init__(self):
        super().__init__()
        self.fr = defaultdict(deque)
        self.frags = {}

    def on_packet(self, p, ctx):
        out = []
        m = p.meta
        if "ip_id" in m:                                           # Teardrop-style: overlapping fragments of one datagram
            key = (p.src, p.dst, m["ip_id"])
            lst = self.frags.setdefault(key, [])
            lo, hi = m["frag_off"], m["frag_off"] + m["frag_len"]
            if any(a < hi and lo < b and (a, b) != (lo, hi) for a, b in lst) and self.rl(("td", p.src), p.ts, 30):
                out.append(self.f(p, "Teardrop-style overlapping IP fragments", "high", mitre="T1498", confidence=0.85,
                                  evidence={"ip_id": m["ip_id"], "range": [lo, hi]}))
            lst.append((lo, hi))
            if len(self.frags) > 5000:
                self.frags.clear()
        if p.ttl is not None and p.ttl <= 2 and not ctx.internal(p.src) and p.proto not in ("ICMP", "ARP") and self.rl(("ttl", p.src), p.ts, 60):
            out.append(self.f(p, "Very low TTL from external host", "info", evidence={"ttl": p.ttl}))
        if p.proto == "TCP" and (("S" in p.flags and "F" in p.flags) or ("S" in p.flags and "R" in p.flags)) \
                and self.rl(("flag", p.src), p.ts, 30):
            out.append(self.f(p, "Invalid TCP flag combination", "low", evidence={"flags": p.flags}))
        if p.meta.get("fragment"):
            dq = self.fr[p.src]; dq.append((p.ts, 1)); prune(dq, p.ts, 10)
            if len(dq) >= ctx.th("frag_per_10s") and self.rl(("frag", p.src), p.ts, 30):
                out.append(self.f(p, "Excessive IP fragmentation (evasion)", "med", count=len(dq)))
        return out
