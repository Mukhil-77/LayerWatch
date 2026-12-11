"""Layer 2/3 and lateral-movement detectors."""
import ipaddress
from collections import defaultdict, deque
from .base import Detector, prune

_BOGON = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")]
ADMIN_PORTS = {445: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 135: "RPC", 22: "SSH", 139: "NetBIOS"}


class NxDomain(Detector):
    bounded = ("q",)
    name = "DNS NXDOMAIN spike"; mitre = "T1568"
    description = "A client receiving many NXDOMAIN answers per minute (DGA lookups, resolver misuse)."

    def __init__(self):
        super().__init__()
        self.q = defaultdict(deque)

    def on_packet(self, p, ctx):
        m = p.meta
        if not (m.get("dns_resp") and m.get("dns_rcode") == 3):
            return []
        dq = self.q[p.dst]; dq.append((p.ts, 1)); prune(dq, p.ts, 60)
        if len(dq) >= ctx.th("nxdomain_per_min") and self.rl(p.dst, p.ts, 30):
            return [self.f(p, "NXDOMAIN spike (possible DGA)", "med", src=p.dst, dst=p.src, count=len(dq), confidence=0.75,
                           evidence={"nxdomain_per_min": len(dq), "last_query": m.get("dns_q", "")})]
        return []


class DhcpAbuse(Detector):
    bounded = ("servers",)
    name = "DHCP abuse"; mitre = "T1557"
    description = "Rogue DHCP servers (a second server answering) and DHCP starvation (many client MACs)."

    def __init__(self):
        super().__init__()
        self.servers = {}; self.disc = deque(); self.first = None

    def on_packet(self, p, ctx):
        m = p.meta
        t = m.get("dhcp_type")
        if not t:
            return []
        out = []
        if self.first is None:
            self.first = p.ts
        if t in (2, 5) and m.get("dhcp_server"):
            srv = m["dhcp_server"]
            trusted = set(ctx.s.dhcp_servers)
            self.servers.setdefault(srv, p.ts)
            known = trusted or {min(self.servers, key=self.servers.get)}      # learn the first server when none is configured
            if srv not in known and self.rl(("rogue", srv), p.ts, 60):
                out.append(self.f(p, f"Rogue DHCP server {srv}", "high", src=srv, dst="LAN", confidence=0.8,
                                  evidence={"server": srv, "expected": sorted(known)}))
        if t == 1:
            self.disc.append((p.ts, m["dhcp_mac"])); prune(self.disc, p.ts, 10)
            macs = {x for _, x in self.disc}
            if len(macs) >= ctx.th("dhcp_discover") and self.rl("starve", p.ts, 30):
                out.append(self.f(p, "DHCP starvation (many client MACs)", "high", src="LAN", dst="DHCP server", count=len(self.disc),
                                  confidence=0.8, evidence={"distinct_macs_10s": len(macs)}))
        return out


class MacFlood(Detector):
    bounded = ("known",)
    name = "MAC flooding"; mitre = "T1557"
    description = "Hundreds of new source MAC addresses in seconds (CAM-table overflow)."

    def __init__(self):
        super().__init__()
        self.seen = deque(); self.known = {}

    def on_packet(self, p, ctx):
        if p.smac in self.known:
            return []
        self.known[p.smac] = p.ts
        self.seen.append((p.ts, p.smac)); prune(self.seen, p.ts, 10)
        if len(self.known) > 100000:
            self.known.clear()
        if len(self.seen) >= ctx.th("mac_flood") and self.rl("macflood", p.ts, 30):
            return [self.f(p, "MAC flooding (CAM table overflow)", "high", src="LAN", dst="switch", count=len(self.seen),
                           confidence=0.85, evidence={"new_macs_10s": len(self.seen)})]
        return []


class VlanHopping(Detector):
    name = "VLAN hopping"; mitre = "T1599"
    description = "Double-tagged 802.1Q / QinQ frames (switch-spoofing and double-tagging attacks)."

    def on_packet(self, p, ctx):
        if p.meta.get("vlan_depth", 0) >= 2 and self.rl(("vlan", p.smac), p.ts, 60):
            return [self.f(p, "Double-tagged VLAN frame (VLAN hopping)", "high", confidence=0.8, evidence={"tags": p.meta["vlan_depth"], "smac": p.smac})]
        return []


class Bogon(Detector):
    name = "Bogon source"; mitre = "T1090"
    description = "Packets claiming a reserved / multicast source address (IP spoofing)."

    def on_packet(self, p, ctx):
        if p.proto == "ARP" or ":" in p.src or (p.sport == 68 and p.dport == 67):       # IPv6 and DHCP clients (0.0.0.0) are legitimate
            return []
        try:
            a = ipaddress.ip_address(p.src)
        except ValueError:
            return []
        if any(a in n for n in _BOGON) and self.rl(("bogon", p.src), p.ts, 60):
            return [self.f(p, f"Spoofed/bogon source address {p.src}", "med", confidence=0.7, evidence={"src": p.src})]
        return []


class Lateral(Detector):
    bounded = ("pairs",)
    name = "Lateral movement"; mitre = "T1021"
    description = "New internal host-to-host relationships on admin ports (SMB, RDP, WinRM, RPC, SSH) after a learning period."

    def __init__(self):
        super().__init__()
        self.pairs, self.t0 = {}, None

    def on_packet(self, p, ctx):
        if p.proto != "TCP" and p.proto not in ("TLS", "HTTP", "FTP"):
            pass
        if p.flags != "S" or p.dport not in ADMIN_PORTS or not ctx.internal(p.src) or not ctx.internal(p.dst):
            return []
        self.t0 = self.t0 or p.ts
        key = (p.src, p.dst, p.dport)
        if p.ts - self.t0 < ctx.th("lateral_learn_s"):
            self.pairs[key] = p.ts
            return []
        if key in self.pairs:
            return []
        self.pairs[key] = p.ts
        svc = ADMIN_PORTS[p.dport]
        return [self.f(p, f"New {svc} relationship {p.src} → {p.dst}", "med", mitre="T1021", confidence=0.7,
                       evidence={"service": svc, "baseline_pairs": len(self.pairs)})]


class Ja3Match(Detector):
    name = "JA3 blocklist"; mitre = "T1573"
    description = "TLS client fingerprints (JA3) on your blocklist (data/intel/ja3.txt, one MD5 per line)."

    def __init__(self, intel):
        super().__init__()
        self.intel = intel

    def on_packet(self, p, ctx):
        j = p.meta.get("ja3")
        if j and j in self.intel.ja3 and self.rl(("ja3", p.src, j), p.ts, 60):
            return [self.f(p, "TLS client fingerprint on JA3 blocklist", "high", confidence=0.85,
                           evidence={"ja3": j, "feed": self.intel.ja3[j], "sni": p.meta.get("sni", "")})]
        return []
