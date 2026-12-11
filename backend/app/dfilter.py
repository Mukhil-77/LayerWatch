"""Wireshark-style display filter, evaluated by a small whitelist parser (never eval).

  ip.addr==10.0.0.5 && tcp.port==80      ip.src!=1.2.3.4 || dns      frame.len>500      threat
Fields: ip.addr ip.src ip.dst port tcp.port udp.port tcp.srcport tcp.dstport frame.len proto names.
"""
import re

_TERM = re.compile(r"^\s*([A-Za-z_.]+)\s*(==|!=|>=|<=|>|<)\s*(\S+)\s*$")
_FIELDS = {
    "ip.addr": lambda p: (p.src, p.dst), "ip.src": lambda p: (p.src,), "ip.dst": lambda p: (p.dst,),
    "port": lambda p: (p.sport, p.dport), "tcp.port": lambda p: (p.sport, p.dport) if p.proto in TCPFAM else (),
    "udp.port": lambda p: (p.sport, p.dport) if p.proto in UDPFAM else (),
    "tcp.srcport": lambda p: (p.sport,) if p.proto in TCPFAM else (), "tcp.dstport": lambda p: (p.dport,) if p.proto in TCPFAM else (),
    "frame.len": lambda p: (p.length,), "frame.number": lambda p: (p.no,),
}
TCPFAM = {"TCP", "HTTP", "TLS", "FTP", "SSH", "TELNET", "POP3", "IMAP", "SMTP"}
UDPFAM = {"UDP", "DNS", "DHCP"}


class FilterError(ValueError):
    pass


def _term(t: str):
    t = t.strip()
    if not t:
        raise FilterError("empty term")
    neg = t.startswith("!")
    if neg:
        t = t[1:].strip()
    m = _TERM.match(t)
    if m:
        f, op, v = m.groups()
        if f not in _FIELDS:
            raise FilterError(f"unknown field {f}")
        num = f in ("port", "tcp.port", "udp.port", "tcp.srcport", "tcp.dstport", "frame.len", "frame.number")
        try:
            val = int(v) if num else v
        except ValueError:
            raise FilterError(f"{f} needs a number")
        get = _FIELDS[f]

        def test(p):
            vals = [x for x in get(p) if x is not None]
            if op == "==":
                return any(x == val for x in vals)
            if op == "!=":
                return all(x != val for x in vals)
            return any({">": x > val, "<": x < val, ">=": x >= val, "<=": x <= val}[op] for x in vals) if num else False
    elif re.fullmatch(r"[A-Za-z0-9_]+", t):
        name = t.upper()
        test = (lambda p: p.threat) if name == "THREAT" else (lambda p: p.proto in TCPFAM) if name == "TCP" else \
            (lambda p: p.proto in UDPFAM) if name == "UDP" else (lambda p: p.proto == name)
    else:
        raise FilterError(f"cannot parse '{t}'")
    return (lambda p: not test(p)) if neg else test


def compile_filter(expr: str):
    if not expr or not expr.strip():
        return lambda p: True
    ors = [[_term(t) for t in part.split("&&")] for part in expr.split("||")]
    return lambda p: any(all(t(p) for t in ands) for ands in ors)
