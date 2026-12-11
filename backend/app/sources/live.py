"""Live capture in its own process so the web layer can never block it.

Linux without a BPF filter: AF_PACKET raw socket (no libpcap needed, needs CAP_NET_RAW).
With a BPF filter, or on Windows/macOS: Scapy sniff (Npcap / libpcap).
"""
import asyncio, multiprocessing as mp, socket, struct, sys, time
from .base import Source
from ..hub import SourceError

PERM = ("Capture needs elevated rights. On Linux grant the interpreter CAP_NET_RAW "
        "(sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))); on Windows install Npcap and run as Administrator.")


def _worker(iface, bpf, promisc, q, stop, drops):
    def put(ts, buf):
        try:
            q.put_nowait((ts, buf))
        except Exception:
            with drops.get_lock():
                drops.value += 1
    try:
        if sys.platform.startswith("linux") and not bpf:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.bind((iface, 0)); s.settimeout(0.5)
            if promisc:
                s.setsockopt(263, 1, struct.pack("iHH8s", socket.if_nametoindex(iface), 1, 0, b""))   # PACKET_MR_PROMISC
            q.put(("ready", ""))
            while not stop.is_set():
                try:
                    buf, addr = s.recvfrom(65535)
                    if iface == "lo" and addr[2] == 4:      # loopback delivers every packet twice; drop the outgoing copy
                        continue
                    put(time.time(), buf)
                except socket.timeout:
                    pass
        else:
            from scapy.all import sniff
            q.put(("ready", ""))
            sniff(iface=iface, filter=bpf or None, store=False, promisc=promisc,
                  prn=lambda p: put(float(p.time), bytes(p)), stop_filter=lambda p: stop.is_set())
    except PermissionError:
        q.put(("error", PERM))
    except Exception as e:
        q.put(("error", f"{type(e).__name__}: {e}"))


class LiveInterfaceSource(Source):
    kind = "live"

    def __init__(self, iface: str, bpf: str = "", promisc: bool = True):
        self.iface, self.bpf, self.promisc = iface, bpf, promisc
        self.label = f"Live capture on {iface}"
        ctx = mp.get_context("spawn")
        self.q, self.stop, self.drops = ctx.Queue(50000), ctx.Event(), ctx.Value("i", 0)
        self.proc = ctx.Process(target=_worker, args=(iface, bpf, promisc, self.q, self.stop, self.drops), daemon=True)
        self.sent = 0

    async def run(self, hub):
        self.proc.start()
        ready, t0 = False, time.time()
        try:
            while True:
                n = 0
                try:
                    while n < 3000:
                        ts, buf = self.q.get_nowait()
                        if ts == "ready":
                            ready = True; continue
                        if ts == "error":
                            raise SourceError(buf)
                        hub.ingest_frame(ts, buf); self.sent += 1; n += 1
                except Exception as e:
                    if isinstance(e, SourceError):
                        raise
                if not ready and not self.proc.is_alive() and self.q.empty():
                    raise SourceError("capture process exited. " + PERM)
                if not ready and time.time() - t0 > 8:
                    raise SourceError("capture did not start within 8 s")
                hub.sampled_out += 0
                await asyncio.sleep(0.01)
        finally:
            self.stop.set()
            self.proc.join(timeout=2)
            if self.proc.is_alive():
                self.proc.terminate()

    def status(self):
        return {"kind": self.kind, "label": self.label, "packets": self.sent, "capture_drops": self.drops.value,
                "iface": self.iface, "bpf": self.bpf, "promisc": self.promisc}
