"""Threat-intel blocklists (IPs and domains). Feeds live in data/intel/<feed>.txt, one entry per line."""
import ipaddress
from pathlib import Path
from .base import Detector


class Intel:
    def __init__(self, folder: Path):
        self.folder, self.ips, self.domains, self.ja3 = Path(folder), {}, {}, {}
        self.load()

    def load(self):
        self.ips.clear(); self.domains.clear(); self.ja3.clear()
        if not self.folder.exists():
            return
        for f in self.folder.glob("*.txt"):
            for ln in f.read_text(errors="ignore").splitlines():
                ln = ln.split("#")[0].strip().lower()
                if not ln:
                    continue
                self.add(ln, f.stem)

    def add(self, entry: str, feed="custom"):
        e = entry.strip().lower()
        if len(e) == 32 and all(c in "0123456789abcdef" for c in e):     # JA3 MD5
            self.ja3[e] = feed
            return
        try:
            ipaddress.ip_address(e)
            self.ips[e] = feed
        except ValueError:
            self.domains[e] = feed

    def domain_hit(self, name: str):
        parts = name.lower().rstrip(".").split(".")
        for i in range(len(parts) - 1):
            d = ".".join(parts[i:])
            if d in self.domains:
                return d, self.domains[d]
        return None

    def any_ip(self, *ips):
        return any(i in self.ips for i in ips)


class IntelMatch(Detector):
    name = "Threat intel"; mitre = "T1071"
    description = "Traffic to or from an IP or domain on a blocklist (abuse.ch, Emerging Threats, custom)."

    def __init__(self, intel: Intel):
        super().__init__()
        self.intel = intel

    def on_packet(self, p, ctx):
        out = []
        for ip in (p.src, p.dst):
            if ip in self.intel.ips and not ctx.internal(ip) and self.rl(("ip", ip, p.src, p.dst), p.ts, 60):
                out.append(self.f(p, f"Traffic with blocklisted IP {ip}", "high", confidence=0.95,
                                  evidence={"indicator": ip, "feed": self.intel.ips[ip]}))
        for k in ("dns_q", "sni", "http_host"):
            v = p.meta.get(k)
            if v and not p.meta.get("dns_resp"):
                hit = self.intel.domain_hit(v)
                if hit and self.rl(("d", hit[0], p.src), p.ts, 60):
                    out.append(self.f(p, f"Blocklisted domain {hit[0]}", "high", dst=hit[0], confidence=0.95,
                                      evidence={"indicator": hit[0], "feed": hit[1], "seen_in": k}))
        return out
