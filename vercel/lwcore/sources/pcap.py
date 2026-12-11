import asyncio, time
import dpkt
from .base import Source
from ..hub import SourceError


def read_pcap(path):
    """Yield (timestamp, frame) from .pcap or .pcapng (Ethernet only)."""
    with open(path, "rb") as f:
        magic = f.read(4); f.seek(0)
        r = dpkt.pcapng.Reader(f) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(f)
        if r.datalink() != dpkt.pcap.DLT_EN10MB:
            raise SourceError("Only Ethernet captures are supported (link type 1)")
        for ts, buf in r:
            yield ts, buf


def ingest_pcap(hub, path) -> int:
    """Synchronous, un-paced ingest (tests and the CLI). Original packet times are preserved."""
    n = 0
    for ts, buf in read_pcap(path):
        hub.ingest_frame(ts, buf); n += 1
    return n


class PcapReplay(Source):
    kind = "pcap"

    def __init__(self, path, speed: float = 1.0):
        self.path, self.speed, self.sent, self.done = str(path), speed, 0, False
        self.label = f"PCAP replay: {self.path.split('/')[-1]}"

    async def run(self, hub):
        first, base = None, time.time()
        for ts, buf in read_pcap(self.path):
            if first is None:
                first = ts
            due = base + (ts - first) / max(self.speed, 0.01)
            delay = due - time.time()
            if delay > 0.002:
                await asyncio.sleep(delay)
            elif self.sent % 200 == 0:
                await asyncio.sleep(0)
            # keep original deltas so windowed detectors behave the same at any replay speed
            hub.ingest_frame(base + (ts - first), buf)
            self.sent += 1
        self.done = True
        while True:
            await asyncio.sleep(3600)

    def status(self):
        return {"kind": self.kind, "label": self.label, "packets": self.sent, "done": self.done, "speed": self.speed}
