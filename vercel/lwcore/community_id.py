"""Community ID v1 flow hash (https://github.com/corelight/community-id-spec).

Suricata and Zeek in Security Onion emit this value, so the same hash lets the
UI correlate an alert, its flow and its packets across every source.
"""
import base64, hashlib, ipaddress, struct

TCP, UDP, ICMP, ICMP6, SCTP = 6, 17, 1, 58, 132
PROTO_NUM = {"TCP": TCP, "UDP": UDP, "ICMP": ICMP, "ICMP6": ICMP6, "SCTP": SCTP}
# ICMPv4 request type -> reply type (the spec treats request and reply as one flow)
_ICMP_PAIR = {8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 17: 18, 18: 17}


def community_id(src: str, dst: str, sport: int | None, dport: int | None,
                 proto: int | str, seed: int = 0) -> str:
    if isinstance(proto, str):
        proto = PROTO_NUM.get(proto.upper(), 0)
    a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    sp, dp = sport or 0, dport or 0
    one_way = False
    if proto == ICMP:  # sport = type, dport = code, or the paired type
        if sp in _ICMP_PAIR:
            dp = _ICMP_PAIR[sp]
        else:
            one_way = True
    if not one_way and (a, sp) > (b, dp):
        a, b, sp, dp = b, a, dp, sp
    buf = struct.pack("!H", seed) + a + b + struct.pack("!BB", proto, 0)
    if proto in (TCP, UDP, SCTP, ICMP, ICMP6):
        buf += struct.pack("!HH", sp, dp)
    return "1:" + base64.b64encode(hashlib.sha1(buf, usedforsecurity=False).digest()).decode()
