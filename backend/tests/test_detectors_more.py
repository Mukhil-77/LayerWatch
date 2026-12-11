"""Second batch: L2/L3, lateral movement, JA3, and the detectors that had no test."""
import hashlib
from conftest import by_name, feed, names
import fixtures as X
from app import frames as F
from app.parse import parse_frame

T0 = X.T0


def test_http_login_brute_force(hub):
    feed(hub, [(T0 + i * 0.5, F.tcp("9.9.9.9", "10.0.0.80", 50000 + i, 80, "PA", F.http_post("/wp-login.php", "log=a&pwd=b"))) for i in range(14)])
    a = by_name(hub, "HTTP login brute force")
    assert a and a[0]["mitre"] == "T1110"


def test_smurf_reply_flood(hub):
    feed(hub, [(T0 + i * 0.05, F.icmp(f"198.51.100.{i + 1}", "10.0.0.12", 0)) for i in range(30)])
    a = by_name(hub, "Smurf")
    assert a and a[0]["mitre"] == "T1498.001"


def test_arp_sweep_and_gratuitous_burst(hub):
    feed(hub, [(T0 + i * 0.1, F.arp(1, "10.0.0.9", f"10.0.0.{100 + i}")) for i in range(35)])
    assert by_name(hub, "ARP sweep")
    feed(hub, [(T0 + 100 + i, F.arp(1, "10.0.0.50", "10.0.0.50")) for i in range(12)])
    assert by_name(hub, "Gratuitous ARP burst")


def test_invalid_flags_and_fragmentation_flood(hub):
    feed(hub, [(T0, F.tcp("1.2.3.4", "10.0.0.5", 4000, 80, "SF"))])
    assert by_name(hub, "Invalid TCP flag")
    feed(hub, [(T0 + i * 0.1, F.ip_fragment("5.6.7.8", "10.0.0.5", 100 + i, 0, 8)) for i in range(25)])
    assert by_name(hub, "Excessive IP fragmentation")


def test_teardrop_overlapping_fragments(hub):
    feed(hub, [(T0, F.ip_fragment("5.6.7.8", "10.0.0.5", 5, 0, 32)), (T0 + .1, F.ip_fragment("5.6.7.8", "10.0.0.5", 5, 24, 32, mf=False))])
    a = by_name(hub, "Teardrop")
    assert a and a[0]["mitre"] == "T1498"


def test_clean_fragments_do_not_alert(hub):
    feed(hub, [(T0, F.ip_fragment("5.6.7.8", "10.0.0.5", 9, 0, 32)), (T0 + .1, F.ip_fragment("5.6.7.8", "10.0.0.5", 9, 32, 32, mf=False))])
    assert not by_name(hub, "Teardrop")


def test_low_ttl_external(hub):
    feed(hub, [(T0, F.tcp("203.0.113.9", "10.0.0.5", 4000, 80, "S", ttl=1))])
    assert by_name(hub, "low TTL")


def test_nxdomain_spike(hub):
    feed(hub, [(T0 + i, F.dns_response("10.0.0.1", "10.0.0.14", f"qwe{i}.example.com", rcode=3, dport=4444)) for i in range(25)])
    a = by_name(hub, "NXDOMAIN")
    assert a and a[0]["mitre"] == "T1568" and a[0]["src"] == "10.0.0.14"


def test_rogue_dhcp_server_learns_first(hub):
    mac = bytes.fromhex("02aabbccddee")
    feed(hub, [(T0, F.dhcp(2, mac, "10.0.0.1")), (T0 + 5, F.dhcp(2, mac, "10.0.0.250"))])
    a = by_name(hub, "Rogue DHCP")
    assert a and a[0]["src"] == "10.0.0.250"


def test_dhcp_trusted_server_setting_and_starvation(hub):
    hub.s.dhcp_servers = ["10.0.0.1"]
    feed(hub, [(T0, F.dhcp(2, b"\x02" * 6, "10.0.0.1"))])
    assert not by_name(hub, "Rogue DHCP")
    feed(hub, [(T0 + i * 0.1, F.dhcp(1, bytes([2, 0, 0, 0, i // 256, i % 256]))) for i in range(40)])
    assert by_name(hub, "DHCP starvation")
    assert not by_name(hub, "Bogon")                                   # 0.0.0.0 -> 255.255.255.255 DHCP is legitimate


def test_mac_flooding(hub):
    feed(hub, [(T0 + i * 0.01, F.raw_eth(bytes([2, 0, 0, 0, i // 256, i % 256]), b"\x04" * 6, "10.0.0.9", "10.0.0.1")) for i in range(250)])
    assert by_name(hub, "MAC flooding")


def test_vlan_hopping_double_tag(hub):
    feed(hub, [(T0, F.vlan_double("10.0.0.9", "10.0.0.1"))])
    a = by_name(hub, "VLAN hopping")
    assert a and a[0]["evidence"]["tags"] == 2


def test_bogon_source(hub):
    feed(hub, [(T0, F.tcp("240.1.2.3", "10.0.0.5", 4000, 80, "S"))])
    assert by_name(hub, "bogon")


def test_lateral_movement_after_learning(hub):
    syn = lambda t, a, b, port: (t, F.tcp(a, b, 40000, port, "S"))
    feed(hub, [syn(T0, "10.0.0.9", "10.0.0.31", 445), syn(T0 + 60, "10.0.0.9", "10.0.0.31", 445)])
    assert not by_name(hub, "relationship")                            # learning period: baseline only
    feed(hub, [syn(T0 + 200, "10.0.0.9", "10.0.0.31", 445)])
    assert not by_name(hub, "relationship")                            # known pair stays quiet
    feed(hub, [syn(T0 + 210, "10.0.0.9", "10.0.0.12", 3389)])
    a = by_name(hub, "RDP relationship")
    assert a and a[0]["mitre"] == "T1021"


def _ja3_reference(version, ciphers, exts, groups, formats):
    g = lambda v: (v & 0x0F0F) == 0x0A0A
    s = ",".join([str(version), "-".join(str(c) for c in ciphers if not g(c)), "-".join(str(e) for e in exts if not g(e)),
                  "-".join(str(x) for x in groups if not g(x)), "-".join(str(f) for f in formats)])
    return s, hashlib.md5(s.encode()).hexdigest()


def test_ja3_fingerprint_matches_spec_algorithm_and_blocklist(hub):
    hello = F.tls_client_hello("bad.example", 0x0303, ciphers=(0x0A0A, 0x1301, 0xC02B), groups=(0x2A2A, 29, 23), formats=(0,))
    p = parse_frame(F.tcp("10.0.0.9", "1.2.3.4", 4000, 443, "PA", hello), 1.0, 1)
    s, md5 = _ja3_reference(771, [0x0A0A, 0x1301, 0xC02B], [0, 10, 11], [0x2A2A, 29, 23], [0])
    assert s == "771,4865-49195,0-10-11,29-23,0"                       # GREASE removed, field order per the JA3 spec
    assert p.meta["ja3_str"] == s and p.meta["ja3"] == md5
    hub.intel.add(md5, "custom-ja3")
    feed(hub, [(T0, F.tcp("10.0.0.9", "1.2.3.4", 4000, 443, "PA", hello))])
    a = by_name(hub, "JA3 blocklist")
    assert a and a[0]["evidence"]["ja3"] == md5


def test_unlisted_ja3_is_quiet(hub):
    feed(hub, [(T0, F.tcp("10.0.0.9", "1.2.3.4", 4000, 443, "PA", F.tls_client_hello("ok.example")))])
    assert not by_name(hub, "JA3")


def test_passive_os_guess_from_ttl(hub):
    feed(hub, [(T0, F.tcp("10.0.0.41", "10.0.0.80", 4000, 80, "S", ttl=128)), (T0 + 1, F.tcp("10.0.0.5", "10.0.0.80", 4001, 80, "S", ttl=64)),
               (T0 + 2, F.tcp("10.0.0.1", "10.0.0.80", 4002, 80, "S", ttl=255))])
    assert hub.hosts["10.0.0.41"].os == "Windows" and hub.hosts["10.0.0.5"].os.startswith("Linux")
    assert hub.hosts["10.0.0.1"].os == "Network device"
