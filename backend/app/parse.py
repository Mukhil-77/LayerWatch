"""Fast frame -> Packet parser (dpkt on the hot path)."""
import hashlib, re, socket
import dpkt
from .community_id import community_id
from .schemas import Packet

APP = {53: "DNS", 80: "HTTP", 8080: "HTTP", 443: "TLS", 22: "SSH", 21: "FTP", 23: "TELNET", 25: "SMTP",
       110: "POP3", 143: "IMAP", 445: "SMB", 3389: "RDP", 123: "NTP", 67: "DHCP", 68: "DHCP", 5900: "VNC"}
_METHODS = (b"GET ", b"POST", b"PUT ", b"HEAD", b"DELE", b"OPTI", b"PATC")
_FLAGS = (("F", 1), ("S", 2), ("R", 4), ("P", 8), ("A", 16), ("U", 32))


def mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _flags(f: int) -> str:
    return "".join(c for c, bit in _FLAGS if f & bit)


def _http(p: bytes, meta: dict) -> bool:
    if not p.startswith(_METHODS):
        return False
    head = p.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    lines = head.split("\r\n")
    first = lines[0]
    method, _, rest = first.partition(" ")
    if not rest:
        return False
    meta["http_method"], meta["http_uri"] = method, rest.rsplit(" HTTP/", 1)[0][:512]
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        k = k.strip().lower()
        if k == "user-agent":
            meta["http_ua"] = v.strip()[:200]
        elif k == "host":
            meta["http_host"] = v.strip()[:200]
        elif k == "authorization":
            meta["http_auth"] = v.strip().split(" ")[0].lower()   # scheme only, never the secret
    meta["http_hdrs"] = " ".join(ln for ln in lines[1:] if not ln.lower().startswith(("authorization", "proxy-authorization")))[:1000]
    body = p.split(b"\r\n\r\n", 1)[1][:512].decode("latin-1", "replace") if b"\r\n\r\n" in p else ""
    meta["http_body"] = body
    return True


def _grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A


def _tls(p: bytes, meta: dict) -> bool:
    """Parse a TLS ClientHello: version, SNI and the JA3 fingerprint (https://github.com/salesforce/ja3)."""
    if len(p) < 11 or p[0] != 0x16 or p[5] != 0x01:
        return False
    meta["tls_version"] = (p[9] << 8) | p[10]
    try:
        i = 11 + 32
        i += 1 + p[i]                                              # session id
        n = (p[i] << 8) | p[i + 1]
        ciphers = [(p[i + 2 + k] << 8) | p[i + 3 + k] for k in range(0, n, 2)]
        i += 2 + n
        i += 1 + p[i]                                              # compression
        end = i + 2 + ((p[i] << 8) | p[i + 1])
        i += 2
        exts, groups, formats = [], [], []
        while i + 4 <= end:
            t, ln = (p[i] << 8) | p[i + 1], (p[i + 2] << 8) | p[i + 3]
            body = p[i + 4:i + 4 + ln]
            if t == 0 and len(body) >= 5:
                meta["sni"] = body[5:5 + ((body[3] << 8) | body[4])].decode("ascii", "replace")
            elif t == 10 and len(body) >= 2:
                groups = [(body[k] << 8) | body[k + 1] for k in range(2, len(body) - 1, 2)]
            elif t == 11 and body:
                formats = list(body[1:1 + body[0]])
            exts.append(t)
            i += 4 + ln
        ja3 = ",".join([str(meta["tls_version"]), "-".join(str(c) for c in ciphers if not _grease(c)),
                        "-".join(str(e) for e in exts if not _grease(e)), "-".join(str(g) for g in groups if not _grease(g)),
                        "-".join(str(f) for f in formats)])
        meta["ja3_str"], meta["ja3"] = ja3, hashlib.md5(ja3.encode(), usedforsecurity=False).hexdigest()
    except Exception:
        pass
    return True


def _dhcp(payload: bytes, meta: dict) -> bool:
    try:
        d = dpkt.dhcp.DHCP(payload)
    except Exception:
        return False
    opts = {t: v for t, v in d.opts if t in (53, 54)}
    if not opts.get(53):                                       # missing or zero-length message-type option
        return False
    meta["dhcp_type"] = opts[53][0]
    meta["dhcp_mac"] = mac(d.chaddr[:6])
    if 54 in opts and len(opts[54]) == 4:
        meta["dhcp_server"] = socket.inet_ntoa(opts[54])
    return True


def parse_frame(buf: bytes, ts: float, no: int) -> Packet | None:
    """Parse one frame. Never raises: hostile or malformed input yields None."""
    try:
        return _parse_frame(buf, ts, no)
    except Exception:
        return None


def _parse_frame(buf: bytes, ts: float, no: int) -> Packet | None:
    try:
        eth = dpkt.ethernet.Ethernet(buf)
    except Exception:
        return None
    meta: dict = {}
    smac, dmac = mac(eth.src), mac(eth.dst)
    vt = getattr(eth, "vlan_tags", None)
    if vt:
        meta["vlan_depth"] = len(vt)
    d = eth.data
    if isinstance(d, dpkt.arp.ARP):
        spa, tpa = socket.inet_ntoa(d.spa), socket.inet_ntoa(d.tpa)
        meta.update(arp_op=d.op, arp_spa=spa, arp_sha=mac(d.sha), arp_tpa=tpa)
        info = (f"Who has {tpa}? Tell {spa}" if d.op == 1 else f"{spa} is at {mac(d.sha)}")
        return Packet(no=no, ts=ts, src=spa, dst=tpa if d.op == 2 else "Broadcast", proto="ARP",
                      length=len(buf), info=info, smac=smac, dmac=dmac, meta=meta)
    if isinstance(d, dpkt.ip.IP):
        src, dst, ttl, ipp = socket.inet_ntoa(d.src), socket.inet_ntoa(d.dst), d.ttl, d.data
        mf = bool(d.mf) or d.offset > 0
        meta["fragment"] = mf
        if mf:
            meta.update(ip_id=d.id, frag_off=d.offset, frag_len=len(d.data), frag_mf=bool(d.mf))
    elif isinstance(d, dpkt.ip6.IP6):
        src, dst, ttl, ipp = socket.inet_ntop(socket.AF_INET6, d.src), socket.inet_ntop(socket.AF_INET6, d.dst), d.hlim, d.data
    else:
        return None
    sport = dport = None
    flags = payload = ""
    proto, info = "IP", ""
    cid_proto = 0
    if isinstance(ipp, dpkt.tcp.TCP):
        proto, sport, dport, cid_proto = "TCP", ipp.sport, ipp.dport, 6
        flags, payload = _flags(ipp.flags), bytes(ipp.data)[:1024]
        info = f"{sport} → {dport} [{', '.join(flags) or 'NONE'}] Len={len(ipp.data)}"
        if payload:
            if _http(payload, meta):
                proto, info = "HTTP", f"{meta['http_method']} {meta['http_uri'][:120]} HTTP/1.1"
            elif _tls(payload, meta):
                proto, info = "TLS", f"Client Hello{' SNI ' + meta['sni'] if 'sni' in meta else ''}"
            elif dport in (21, 110, 143, 23) and payload[:5].upper().startswith((b"USER ", b"PASS ", b"LOGIN")):
                proto = APP[dport]
                meta["cleartext"] = proto
                info = payload.split(b"\r\n")[0][:5].decode("ascii", "replace") + " ****"   # mask secrets
    elif isinstance(ipp, dpkt.udp.UDP):
        proto, sport, dport, cid_proto = "UDP", ipp.sport, ipp.dport, 17
        payload = bytes(ipp.data)[:1024]
        info = f"{sport} → {dport} Len={len(ipp.data)}"
        if 53 in (sport, dport):
            try:
                dns = dpkt.dns.DNS(bytes(ipp.data))
                if dns.qd:
                    q = dns.qd[0]
                    meta.update(dns_q=q.name.lower(), dns_type=q.type, dns_resp=bool(dns.qr), dns_rcode=dns.rcode,
                                dns_len=len(ipp.data))
                    proto = "DNS"
                    tn = {1: "A", 16: "TXT", 28: "AAAA", 10: "NULL", 15: "MX"}.get(q.type, str(q.type))
                    info = f"{'Response' if dns.qr else 'Query'} {tn} {q.name}"
            except Exception:
                pass
        elif dport in (67, 68) or sport in (67, 68):
            proto, info = "DHCP", "DHCP message"
            if _dhcp(payload, meta):
                info = {1: "DHCP Discover", 2: "DHCP Offer", 3: "DHCP Request", 5: "DHCP ACK"}.get(meta["dhcp_type"], "DHCP message")
    elif isinstance(ipp, dpkt.icmp.ICMP):
        proto, cid_proto = "ICMP", 1
        sport, dport = ipp.type, ipp.code
        info = {8: "Echo (ping) request", 0: "Echo (ping) reply", 3: "Destination unreachable"}.get(ipp.type, f"Type {ipp.type}")
    else:
        proto = "IP"
    app = APP.get(dport or 0) or APP.get(sport or 0) or ""
    try:
        cid = community_id(src, dst, sport, dport, cid_proto) if cid_proto else ""
    except Exception:
        cid = ""
    return Packet.model_construct(no=no, ts=ts, src=src, dst=dst, sport=sport, dport=dport, proto=proto, app=app,
                                  length=len(buf), flags=flags, ttl=ttl, info=info, smac=smac, dmac=dmac,
                                  community_id=cid, threat=False, payload=payload if isinstance(payload, bytes) else b"",
                                  meta=meta)


_RED = [re.compile(rb"(PASS )([^\r\n]+)"), re.compile(rb"(?i)(authorization:\s*\w+\s+)([^\r\n]+)"),
        re.compile(rb"(?i)((?:password|passwd|pwd)=)([^&\s\r\n]+)"), re.compile(rb"(LOGIN \S+ )([^\r\n]+)")]


def redact(buf: bytes) -> bytes:
    """Mask credentials in place (same length) BEFORE parsing or storing: no raw secret is ever kept."""
    if b"ASS" not in buf and b"uth" not in buf and b"assw" not in buf and b"wd=" not in buf and b"LOGIN" not in buf:
        return buf
    for rx in _RED:
        buf = rx.sub(lambda m: m.group(1) + b"*" * len(m.group(2)), buf)
    return buf
