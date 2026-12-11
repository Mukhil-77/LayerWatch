"""Read-side computations for the API (overview, analytics, sensors, packet detail)."""
import os, shutil, time
from collections import Counter
from . import geo, mitre
from .config import DATA_DIR

try:
    import psutil
except Exception:  # optional
    psutil = None


def overview(hub) -> dict:
    s = list(hub.series)
    last = s[-1] if s else {"pps": 0, "bps": 0, "flows": 0, "open_alerts": 0, "sev": {}}
    tail = s[-10:]
    sev = Counter(a["severity"] for a in hub.open_alerts())
    delays = [a["ts"] - hub.flows[a["community_id"]].first for a in hub.alerts.values()
              if a["community_id"] in hub.flows and a["ts"] >= hub.flows[a["community_id"]].first]
    return {"pps": last["pps"], "bps": last["bps"], "flows": last["flows"], "open_alerts": sum(sev.values()),
            "severity": {k: sev.get(k, 0) for k in ("crit", "high", "med", "low", "info")},
            "mttd_s": round(sum(delays) / len(delays), 1) if delays else None,
            "spark": {"pps": [x["pps"] for x in tail], "bps": [x["bps"] for x in tail],
                      "flows": [x["flows"] for x in tail], "alerts": [x["open_alerts"] for x in tail]},
            "top_talkers": [{"ip": h.ip, "bytes": h.bytes} for h in hub.top_talkers(5)],
            "total_packets": hub.total_packets, "total_bytes": hub.total_bytes,
            "source": hub.source.status() if hub.source else None, "warning": hub.warning,
            "detectors": {"total": len(hub.detectors), "disabled": len(hub.s.disabled_detectors)},
            "intel": {"ips": len(hub.intel.ips), "domains": len(hub.intel.domains)},
            "rules": {"loaded": len(hub.rules.rules), "enabled": sum(1 for r in hub.rules.rules if r["enabled"])},
            "drops": hub.sampled_out}


def series(hub, seconds=300):
    return list(hub.series)[-seconds:]


def analytics(hub) -> dict:
    hub.flush_store()
    since = hub.ref_time() - 7 * 86400
    al = hub.store.list_alerts(since=since, limit=5000)
    heat = [[0] * 24 for _ in range(7)]
    for a in al:
        t = time.gmtime(a["ts"])
        heat[t.tm_wday][t.tm_hour] += 1
    types = Counter(a["detector"] for a in al)
    tech = Counter(a["mitre"] for a in al if a["mitre"])
    ctry, origins = Counter(), {}
    for a in al:
        g = geo.lookup(a["src"])
        if g:
            ctry[(g["cc"], g["country"])] += 1
            o = origins.setdefault(a["src"], {"ip": a["src"], **g, "count": 0})
            o["count"] += 1
    links = Counter()
    for f in hub.flows.values():
        links[(f.src, f.app or f.proto, f.dst)] += f.bytes
    return {"proto_mix": hub.proto_bytes.most_common(7),
            "top_ports": [[p, n] for p, n in hub.port_flows.most_common(9) if p][:8],
            "size_hist": [hub.size_hist.get(i, 0) for i in range(13)],
            "tcp_flags": dict(hub.flag_counts), "heatmap": heat, "attack_types": types.most_common(8),
            "mitre": [{"id": t, "count": n, "tactic": mitre.tactic(t), "name": mitre.TECH.get(t, ("", ""))[0]} for t, n in tech.most_common()],
            "countries": [{"cc": c, "country": n, "count": v} for (c, n), v in ctry.most_common(8)],
            "origins": sorted(origins.values(), key=lambda o: -o["count"])[:12],
            "sankey": [{"src": s, "service": a, "dst": d, "bytes": b} for (s, a, d), b in links.most_common(12)]}


def role_for(h) -> str:
    sv = set(h.services)
    for ports, role in (({53}, "DNS server"), ({80, 443, 8080}, "Web server"), ({445}, "File server"), ({22}, "SSH server"), ({21}, "FTP server")):
        if sv & ports:
            return role
    return "Gateway" if h.ip.endswith(".1") else "Workstation"


def hosts(hub):
    out = []
    for h in sorted(hub.hosts.values(), key=lambda h: -h.risk)[:300]:
        g = geo.lookup(h.ip)
        out.append({**h.model_dump(), "role": role_for(h), "country": g["cc"] if g else None})
    return out


def packet_detail(hub, no: int):
    raw = next((r for r in reversed(hub.raw) if r[0] == no), None)
    p = next((p for p in reversed(hub.packets) if p.no == no), None)
    if not raw or not p:
        return None
    buf = raw[2]
    rows = []
    for off in range(0, min(len(buf), 512), 16):
        ch = buf[off:off + 16]
        rows.append({"offset": f"{off:04x}", "hex": " ".join(f"{b:02x}" for b in ch),
                     "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in ch)})   # data only; the UI escapes too
    tree = [{"layer": f"Frame {no}", "detail": f"{len(buf)} bytes on wire, captured at {p.ts:.6f}"},
            {"layer": "Ethernet II", "detail": f"Src {p.smac}, Dst {p.dmac}"}]
    if p.proto == "ARP":
        tree.append({"layer": "ARP", "detail": p.info})
    else:
        tree.append({"layer": "Internet Protocol", "detail": f"Src {p.src}, Dst {p.dst}, TTL {p.ttl}"})
        if p.sport is not None and p.proto != "ICMP":
            tree.append({"layer": "TCP" if p.proto in ("TCP", "HTTP", "TLS", "FTP") else "UDP",
                         "detail": f"{p.sport} → {p.dport}" + (f" flags [{', '.join(p.flags)}]" if p.flags else "")})
        if p.proto not in ("TCP", "UDP", "IP"):
            tree.append({"layer": p.proto, "detail": p.info})
    return {"packet": p.model_dump(), "wire": p.wire(), "tree": tree, "hex": rows, "community_id": p.community_id}


def sensors(hub) -> dict:
    out = {"time": time.time(), "cpu": None, "mem": None, "disk": None, "nics": [], "services": []}
    if psutil:
        out["cpu"] = psutil.cpu_percent(interval=None)
        vm = psutil.virtual_memory()
        out["mem"] = {"used": vm.used, "total": vm.total, "percent": vm.percent}
        path = "/nsm" if os.path.isdir("/nsm") else str(DATA_DIR if DATA_DIR.exists() else "/")
        du = shutil.disk_usage(path)
        out["disk"] = {"path": path, "used": du.used, "total": du.total, "percent": round(du.used / du.total * 100, 1)}
        st, io = psutil.net_if_stats(), psutil.net_io_counters(pernic=True)
        for n, s in st.items():
            c = io.get(n)
            out["nics"].append({"name": n, "up": s.isup, "speed": s.speed, "rx_bytes": c.bytes_recv if c else 0,
                                "rx_packets": c.packets_recv if c else 0, "drops": (c.dropin if c else 0)})
        names = {p.info["name"] for p in psutil.process_iter(["name"])}
    else:
        names = set()
    src = hub.source.status() if hub.source else {}
    out["services"] = [
        {"name": "Capture engine", "state": "running" if hub.source else "stopped", "detail": src.get("label", "")},
        {"name": "Suricata", "state": "running" if "suricata" in names else "not detected", "detail": ""},
        {"name": "Zeek", "state": "running" if ("zeek" in names or "zeekctl" in names) else "not detected", "detail": ""},
        {"name": "Threat-intel lists", "state": "loaded", "detail": f"{len(hub.intel.ips)} IPs, {len(hub.intel.domains)} domains"},
        {"name": "Signature rules", "state": "loaded", "detail": f"{len(hub.rules.rules)} rules"}]
    out["capture"] = {"drops_pct": round(hub.sampled_out / max(1, hub.total_packets) * 100, 3), "ws_dropped": sum(s.dropped for s in hub.subs)}
    return out


def interfaces():
    if not psutil:
        import socket
        return [{"name": n, "up": True} for _, n in socket.if_nameindex()]
    st = psutil.net_if_stats()
    return [{"name": n, "up": s.isup, "speed": s.speed} for n, s in st.items()]
