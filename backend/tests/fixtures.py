"""PCAP-style fixtures built in memory with the same frame builders the simulator uses."""
import random
from app import frames as F

T0 = 1_700_000_000.0


def port_scan(n=200, src="185.220.101.4", dst="10.0.0.12", flags="S", t=T0):
    return [(t + i * 0.01, F.tcp(src, dst, 44211, 1 + i, flags)) for i in range(n)]


def host_sweep(n=40, src="10.0.0.9"):
    return [(T0 + i * 0.05, F.tcp(src, f"10.0.0.{100 + i}", 40000, 445, "S")) for i in range(n)]


def brute(service_port=22, n=30, src="45.155.205.9", dst="10.0.0.5"):
    return [(T0 + i * 0.4, F.tcp(src, dst, 39000 + i, service_port, "S")) for i in range(n)]


def dns_tunnel(n=28):
    r = random.Random(1)
    return [(T0 + i * 0.5, F.dns_query("10.0.0.41", "8.8.4.4", "".join(r.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(30)) + ".t.badcdn.top", 16))
            for i in range(n)]


def normal_dns(n=60):
    names = ["www.example.com", "mail.example.com", "api.github.com", "cdn.jsdelivr.net", "update.microsoft.com"]
    return [(T0 + i * 0.5, F.dns_query("10.0.0.14", "10.0.0.1", names[i % 5])) for i in range(n)]


def web(uri, ua="Mozilla/5.0", t=T0):
    return [(t, F.tcp("198.51.100.23", "10.0.0.80", 50000, 80, "PA", F.http_get(uri, ua=ua)))]


def beacon(period=10.0, n=12, jitter=0.2):
    r = random.Random(2)
    return [(T0 + i * period + r.uniform(-jitter, jitter), F.tcp("10.0.0.77", "103.41.167.2", 41000 + i, 443, "S")) for i in range(n)]


def human_browsing(n=12):
    r = random.Random(3)
    t, out = T0, []
    for i in range(n):
        t += r.uniform(1, 90)
        out.append((t, F.tcp("10.0.0.14", "151.101.1.69", 42000 + i, 443, "S")))
    return out


def bulk_out(mb=25, src="10.0.0.23", dst="91.214.124.7"):
    pkt = F.tcp(src, dst, 51234, 443, "PA", bytes(1400))
    n = int(mb * 1e6 / len(pkt))
    return [(T0 + i * 0.003, pkt) for i in range(n)]


def arp_spoof():
    return [(T0, F.arp(2, "10.0.0.1", "10.0.0.9")), (T0 + 5, F.arp(2, "10.0.0.1", "10.0.0.9", smac=bytes.fromhex("02deadbeef01")))]


def ftp_login():
    return [(T0, F.tcp("10.0.0.52", "10.0.0.31", 40001, 21, "PA", b"USER backup\r\n")),
            (T0 + .1, F.tcp("10.0.0.52", "10.0.0.31", 40001, 21, "PA", b"PASS hunter2\r\n"))]


def syn_flood(n=1500, dst="10.0.0.80"):
    return [(T0 + i * 0.002, F.tcp(f"203.0.113.{i % 200 + 1}", dst, 1024 + i, 80, "S")) for i in range(n)]


def udp_flood(n=800):
    return [(T0 + i * 0.002, F.udp(f"203.0.113.{i % 50 + 1}", "10.0.0.80", 4000 + i % 100, 9999, b"x" * 100)) for i in range(n)]


def icmp_flood(n=400):
    return [(T0 + i * 0.002, F.icmp("203.0.113.9", "10.0.0.80", 8)) for i in range(n)]


def land():
    return [(T0, F.tcp("10.0.0.80", "10.0.0.80", 80, 80, "S"))]


def dns_amp(n=60):
    return [(T0 + i * 0.05, F.dns_response("8.8.8.8", "10.0.0.80", "isc.org", 255, size=900, dport=4444)) for i in range(n)]


def tls_old():
    return [(T0, F.tcp("10.0.0.9", "52.95.110.1", 40010, 443, "PA", F.tls_client_hello("legacy.example.net", 0x0301)))]


def tls_modern():
    return [(T0, F.tcp("10.0.0.9", "52.95.110.1", 40010, 443, "PA", F.tls_client_hello("ok.example.net", 0x0303)))]


def normal_mix(sim_seconds=60, seed=5):
    """Background sessions only (no staged incidents) in timestamp order."""
    from app.sources.simulator import Simulator
    s = Simulator(seed=seed)
    for i in range(int(sim_seconds * 20)):
        s.session(T0 + i * 0.05)
    out = []
    while s.heap:
        t, _, b = __import__("heapq").heappop(s.heap)
        out.append((t, b))
    return out
