"""Build real Ethernet frames in memory with dpkt.

Used by the simulator (so the demo exercises the exact same parse -> detect path
as live capture) and by the test fixtures. Frames are never transmitted.
"""
import random, socket, struct
import dpkt

_MACS: dict[str, bytes] = {}
def mac_for(ip: str) -> bytes:
    if ip not in _MACS:
        r = random.Random(ip)
        _MACS[ip] = bytes([0x02, 0x1A, r.randrange(256), r.randrange(256), r.randrange(256), r.randrange(256)])
    return _MACS[ip]

def _ip(src, dst, proto, data, ttl=64) -> dpkt.ip.IP:
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, ttl=ttl, data=data)
    ip.len = 20 + len(bytes(data))
    return ip

def _eth(src, dst, ip, smac=None) -> bytes:
    return bytes(dpkt.ethernet.Ethernet(src=smac or mac_for(src), dst=mac_for(dst),
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))

def tcp(src, dst, sport, dport, flags="S", payload=b"", seq=1, ack=0, ttl=64, smac=None) -> bytes:
    f = 0
    for ch in flags:
        f |= {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16, "U": 32}[ch]
    t = dpkt.tcp.TCP(sport=sport, dport=dport, flags=f, seq=seq, ack=ack, win=64240, data=payload)
    return _eth(src, dst, _ip(src, dst, dpkt.ip.IP_PROTO_TCP, t, ttl), smac)

def udp(src, dst, sport, dport, payload=b"", smac=None) -> bytes:
    u = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    u.ulen = 8 + len(payload)
    return _eth(src, dst, _ip(src, dst, dpkt.ip.IP_PROTO_UDP, u), smac)

def icmp(src, dst, typ=8, code=0) -> bytes:
    ic = dpkt.icmp.ICMP(type=typ, code=code, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"abcdefgh"))
    return _eth(src, dst, _ip(src, dst, dpkt.ip.IP_PROTO_ICMP, ic))

def dns_query(src, dst, name, qtype=dpkt.dns.DNS_A, sport=None) -> bytes:
    d = dpkt.dns.DNS(id=random.randrange(65535), qr=dpkt.dns.DNS_Q, opcode=0,
                     qd=[dpkt.dns.DNS.Q(name=name, type=qtype)])
    return udp(src, dst, sport or random.randrange(20000, 60000), 53, bytes(d))

def dns_response(src, dst, name, qtype=dpkt.dns.DNS_A, size=0, dport=None, rcode=0) -> bytes:
    d = dpkt.dns.DNS(id=1, qr=dpkt.dns.DNS_R, rcode=rcode, qd=[dpkt.dns.DNS.Q(name=name, type=qtype)])
    return udp(src, dst, 53, dport or 40000, bytes(d) + b"\x00" * size)

def arp(op, sha_ip, tha_ip, smac=None, spa=None) -> bytes:
    spa = spa or sha_ip
    a = dpkt.arp.ARP(op=op, sha=smac or mac_for(sha_ip), spa=socket.inet_aton(spa),
                     tha=b"\x00" * 6 if op == 1 else mac_for(tha_ip), tpa=socket.inet_aton(tha_ip))
    return bytes(dpkt.ethernet.Ethernet(src=smac or mac_for(sha_ip),
                 dst=b"\xff" * 6 if op == 1 else mac_for(tha_ip), type=dpkt.ethernet.ETH_TYPE_ARP, data=a))

def http_get(uri, host="shop.internal", ua="Mozilla/5.0", extra="") -> bytes:
    return f"GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n{extra}\r\n".encode()

def http_post(uri, body, host="shop.internal", ua="Mozilla/5.0") -> bytes:
    return (f"POST {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}").encode()

def tls_client_hello(sni="example.org", version=0x0303, ciphers=(0x1301,), groups=(), formats=()) -> bytes:
    name = sni.encode()
    ext_sni = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    if groups:
        ext_sni += struct.pack("!HHH", 10, 2 + 2 * len(groups), 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)
    if formats:
        ext_sni += struct.pack("!HHB", 11, 1 + len(formats), len(formats)) + bytes(formats)
    cs = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (struct.pack("!H", version) + b"\x00" * 32 + b"\x00" + struct.pack("!H", len(cs)) + cs
            + b"\x01\x00" + struct.pack("!H", len(ext_sni)) + ext_sni)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs

def pcap_bytes(frames: list[tuple[float, bytes]]) -> bytes:
    import io
    buf = io.BytesIO()
    w = dpkt.pcap.Writer(buf)
    for ts, f in frames:
        w.writepkt(f, ts)
    return buf.getvalue()


def vlan_double(src, dst, outer=10, inner=20) -> bytes:
    """QinQ / double-tagged frame (VLAN-hopping style)."""
    ip = _ip(src, dst, dpkt.ip.IP_PROTO_ICMP, dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"x")))
    V = dpkt.ethernet.VLANtag8021Q
    return bytes(dpkt.ethernet.Ethernet(src=mac_for(src), dst=mac_for(dst), type=dpkt.ethernet.ETH_TYPE_IP,
                                        vlan_tags=[V(pri=0, cfi=0, id=outer), V(pri=0, cfi=0, id=inner)], data=ip))

def ip_fragment(src, dst, ip_id, offset, size, mf=True) -> bytes:
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=dpkt.ip.IP_PROTO_UDP, id=ip_id, data=b"A" * size)
    ip.mf = 1 if mf else 0
    ip.offset = offset
    ip.len = 20 + size
    return _eth(src, dst, ip)

def dhcp(kind, client_mac: bytes, server_ip="10.0.0.1", xid=1) -> bytes:
    """kind: 1 discover, 2 offer, 3 request, 5 ack"""
    opts = [(53, bytes([kind]))] + ([(54, socket.inet_aton(server_ip))] if kind in (2, 5) else []) + [(255, b"")]
    d = dpkt.dhcp.DHCP(op=2 if kind in (2, 5) else 1, xid=xid, chaddr=client_mac + b"\x00" * 10, opts=tuple(opts))
    if kind in (2, 5):
        return udp(server_ip, "255.255.255.255", 67, 68, bytes(d), smac=mac_for(server_ip))
    return udp("0.0.0.0", "255.255.255.255", 68, 67, bytes(d), smac=client_mac)

def raw_eth(src_mac: bytes, dst_mac: bytes, src, dst) -> bytes:
    """Frame with an arbitrary source MAC (MAC-flooding style)."""
    ip = _ip(src, dst, dpkt.ip.IP_PROTO_ICMP, dpkt.icmp.ICMP(type=8, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"x")))
    return bytes(dpkt.ethernet.Ethernet(src=src_mac, dst=dst_mac, type=dpkt.ethernet.ETH_TYPE_IP, data=ip))
