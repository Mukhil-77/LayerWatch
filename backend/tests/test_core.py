import dpkt
from app import frames as F
from app.community_id import community_id
from app.dfilter import FilterError, compile_filter
from app.parse import parse_frame, redact
from app.scoring import score
from app.detect.behaviour import entropy
from app.detect.rules import parse_suricata
import pytest


def test_community_id_known_vectors():
    assert community_id("128.232.110.120", "66.35.250.204", 34855, 80, "TCP") == "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    assert community_id("192.168.1.52", "8.8.8.8", 54585, 53, "UDP") == "1:d/FP5EW3wiY1vCndhwleRRKHowQ="
    assert community_id("192.168.0.89", "192.168.0.1", 8, 0, "ICMP") == "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="


def test_community_id_is_direction_independent():
    a = community_id("10.0.0.5", "1.1.1.1", 5555, 443, "TCP")
    assert a == community_id("1.1.1.1", "10.0.0.5", 443, 5555, "TCP")
    assert community_id("10.0.0.5", "1.1.1.1", 8, 0, "ICMP") == community_id("1.1.1.1", "10.0.0.5", 0, 8, "ICMP")


def test_parse_http_dns_tls_arp():
    p = parse_frame(F.tcp("10.0.0.5", "10.0.0.80", 4444, 80, "PA", F.http_get("/a?id=1' or 1=1--", ua="sqlmap/1.7")), 1.0, 1)
    assert p.proto == "HTTP" and p.meta["http_ua"] == "sqlmap/1.7" and p.meta["http_uri"] == "/a?id=1' or 1=1--"
    p = parse_frame(F.dns_query("10.0.0.41", "8.8.8.8", "x.example.com", 16), 1.0, 2)
    assert p.proto == "DNS" and p.meta["dns_q"] == "x.example.com" and p.meta["dns_type"] == 16
    p = parse_frame(F.tcp("10.0.0.5", "1.2.3.4", 4444, 443, "PA", F.tls_client_hello("cdn.example.net", 0x0301)), 1.0, 3)
    assert p.proto == "TLS" and p.meta["sni"] == "cdn.example.net" and p.meta["tls_version"] == 0x0301
    p = parse_frame(F.arp(2, "10.0.0.1", "10.0.0.9"), 1.0, 4)
    assert p.proto == "ARP" and p.meta["arp_spa"] == "10.0.0.1"
    assert parse_frame(b"\x00\x01", 1.0, 5) is None            # garbage is dropped, never raises


def test_credentials_are_redacted_before_storage(hub):
    for buf in (F.tcp("10.0.0.52", "10.0.0.31", 40001, 21, "PA", b"PASS hunter2\r\n"),
                F.tcp("10.0.0.14", "10.0.0.80", 4, 80, "PA", F.http_get("/admin", extra="Authorization: Basic YWRtaW46c2VjcmV0\r\n")),
                F.tcp("10.0.0.14", "10.0.0.80", 5, 80, "PA", F.http_post("/login", "user=a&password=s3cr3tpass"))):
        hub.ingest_frame(1.0, buf)
    raw = b"".join(r[2] for r in hub.raw)
    for secret in (b"hunter2", b"YWRtaW46c2VjcmV0", b"s3cr3tpass"):
        assert secret not in raw
    assert not any("hunter2" in p.info for p in hub.packets)
    assert redact(b"nothing here") == b"nothing here"


def test_entropy():
    assert entropy("aaaaaaaa") == 0 and entropy("www") < 1.6 and entropy("x7f3k9q2m1z8v5b4n6c0w2e1r3t5y7") > 4


def test_scoring_formula_and_bands():
    assert score("high", 1.0, 1.0, 1.0) == (70, "high")
    assert score("high", 1.4, 1.0, 1.0)[1] == "crit"            # critical asset escalates
    assert score("med", 1.0, 1.0, 0.0)[0] == 25                  # low confidence halves the base
    assert score("crit", 1.5, 1.25, 1.0)[0] == 100               # capped


def test_display_filter():
    p = parse_frame(F.tcp("10.0.0.5", "10.0.0.80", 4444, 80, "PA", F.http_get("/")), 1, 1)
    assert compile_filter("ip.addr==10.0.0.5 && tcp.port==80")(p)
    assert not compile_filter("ip.addr==9.9.9.9")(p)
    assert compile_filter("dns || http")(p) and compile_filter("frame.len>20")(p) and compile_filter("!tcp.port==22")(p)
    assert compile_filter("")(p)
    for bad in ("__import__('os')", "ip.addr ~~ 1", "nosuch.field==1"):
        with pytest.raises(FilterError):
            compile_filter(bad)


def test_suricata_rule_import_subset():
    r, ign = parse_suricata('alert tcp any any -> any 80 (msg:"ET WEB x"; content:"/etc/passwd"; nocase; sid:1; rev:1; '
                            'classtype:web-application-attack; metadata:mitre_technique_id T1190; threshold:type limit,track by_src;)')
    assert r["id"] == 1 and r["dport"] == [80] and r["mitre"] == "T1190" and r["severity"] == "med" and r["nocase"]
    assert ign == ["threshold"]                                  # unsupported options are reported, not silently dropped
    assert parse_suricata("# comment")[0] is None and parse_suricata("garbage")[0] is None
