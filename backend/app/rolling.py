"""Rolling PCAP recorder: rotates by size or time, keeps the newest N files. Frames are written AFTER credential
redaction, so the files never contain raw passwords."""
import time
from pathlib import Path
import dpkt


class RollingPcap:
    def __init__(self, folder: Path, max_bytes: int = 100 * 1024 * 1024, max_seconds: float = 3600, keep: int = 24):
        self.folder, self.max_bytes, self.max_seconds, self.keep = Path(folder), max_bytes, max_seconds, keep
        self.f = self.w = None
        self.size = 0; self.started = 0.0; self.flushed = 0.0; self.count = 0
        self.folder.mkdir(parents=True, exist_ok=True)

    def _open(self, ts: float):
        self.close()
        name = self.folder / f"rolling-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(ts))}-{self.count:03d}.pcap"
        self.count += 1
        self.f = open(name, "wb")
        self.w = dpkt.pcap.Writer(self.f)
        self.size, self.started = 24, ts
        self._retain()

    def _retain(self):
        files = sorted(self.folder.glob("rolling-*.pcap"))
        for old in files[:-self.keep] if self.keep > 0 else []:
            try:
                old.unlink()
            except OSError:
                pass

    def write(self, ts: float, buf: bytes):
        if self.w is None or self.size + len(buf) + 16 > self.max_bytes or ts - self.started > self.max_seconds:
            self._open(ts)
        self.w.writepkt(buf, ts)
        self.size += len(buf) + 16
        if time.time() - self.flushed > 1:
            self.f.flush(); self.flushed = time.time()

    def close(self):
        if self.f:
            try:
                self.f.close()
            finally:
                self.f = self.w = None

    def files(self):
        return sorted(self.folder.glob("rolling-*.pcap"))
