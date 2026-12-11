from collections import deque
from ..schemas import Finding, Packet


class Ctx:
    """Per-packet context handed to detectors."""
    def __init__(self, settings):
        self.s = settings
        self._nets = settings.networks()
        self._cache: dict[str, bool] = {}

    def refresh(self):
        self._nets = self.s.networks()
        self._cache.clear()

    def internal(self, ip: str) -> bool:
        v = self._cache.get(ip)
        if v is None:
            import ipaddress
            try:
                a = ipaddress.ip_address(ip)
                v = any(a in n for n in self._nets)
            except ValueError:
                v = False
            if len(self._cache) > 50000:
                self._cache.clear()
            self._cache[ip] = v
        return v

    def th(self, k: str) -> float:
        return self.s.thresholds[k]


def prune(dq: deque, now: float, window: float):
    while dq and dq[0][0] < now - window:
        dq.popleft()


class Detector:
    bounded: tuple = ()          # attribute names of dicts that attackers can grow by varying addresses, MACs, names
    MAX_KEYS = 20000
    name = "detector"
    mitre = ""
    description = ""

    def __init__(self):
        self._rl: dict = {}

    def trim(self):
        """Hard ceiling on per-key state: drop the oldest-created keys once a table passes MAX_KEYS."""
        import itertools
        for name in self.bounded:
            d = getattr(self, name, None)
            if d is not None and len(d) > self.MAX_KEYS:
                for k in list(itertools.islice(d, len(d) - self.MAX_KEYS // 2)):
                    d.pop(k, None)

    def rl(self, key, now: float, secs: float) -> bool:
        """Rate limit: True at most once per `secs` of packet time for `key`."""
        last = self._rl.get(key)
        if last is not None and now - last < secs:
            return False
        if len(self._rl) > 20000:
            self._rl.clear()
        self._rl[key] = now
        return True

    def on_packet(self, p: Packet, ctx: Ctx) -> list[Finding]:
        return []

    def gc(self, now: float):
        for k in [k for k, t in self._rl.items() if now - t > 600]:
            del self._rl[k]

    def f(self, p: Packet, name: str, sev: str, **kw) -> Finding:
        kw.setdefault("mitre", self.mitre)
        kw.setdefault("src", p.src)
        kw.setdefault("dst", p.dst)
        return Finding(detector=self.name, name=name, severity=sev, ts=p.ts,
                       community_id=p.community_id, **kw)
