"""Signature engine: YAML rules + importer for a Suricata-rule subset.

Supported Suricata options: msg, content (with |hex| and nocase), pcre, flags, sid, classtype,
metadata:mitre_technique_id. Header: protocol, ports, direction. Anything else is ignored and
reported in the import result so nothing is silently claimed as supported.
"""
import re, threading
from pathlib import Path
import yaml
from .base import Detector

TCPFAM = {"TCP", "HTTP", "TLS", "FTP", "POP3", "IMAP", "TELNET", "SMTP"}
UDPFAM = {"UDP", "DNS", "DHCP"}
CLASS_SEV = {"trojan-activity": "high", "attempted-admin": "high", "successful-admin": "crit", "shellcode-detect": "high",
             "web-application-attack": "med", "attempted-recon": "low", "bad-unknown": "med", "policy-violation": "low"}


def decode_content(s: str) -> bytes:
    out = b""
    for part in re.split(r"(\|[0-9a-fA-F\s]+\|)", s):
        if part.startswith("|") and part.endswith("|") and len(part) > 1:
            out += bytes.fromhex(part.strip("|").replace(" ", ""))
        else:
            out += part.encode("latin-1", "replace")
    return out


def _ports(v):
    if v in (None, "any", ""):
        return []
    v = v.strip("[]")
    return [int(x) for x in v.split(",") if x.strip().isdigit()]


_HDR = re.compile(r"^(alert|drop|pass|reject)\s+(\w+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$", re.S)
_OPT = re.compile(r'\s*([A-Za-z_.]+)\s*(?::\s*((?:"(?:[^"\\]|\\.)*"|[^;"])*))?;')


def parse_suricata(line: str):
    """Returns (rule dict | None, list of ignored option names)."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None, []
    m = _HDR.match(line)
    if not m:
        return None, ["unparseable"]
    _, proto, _sa, sport, _d, _da, dport, body = m.groups()
    r = {"id": 0, "name": "", "enabled": True, "severity": "med", "mitre": "", "proto": proto.lower(),
         "dport": _ports(dport), "sport": _ports(sport), "flags": "", "content": [], "pcre": [], "nocase": False,
         "source": "Imported"}
    ignored = []
    for k, v in _OPT.findall(body):
        v = (v or "").strip()
        if k == "msg":
            r["name"] = v.strip('"')
        elif k == "sid":
            r["id"] = int(v)
        elif k == "content":
            r["content"].append(v.strip('"'))
        elif k == "nocase":
            r["nocase"] = True
        elif k == "pcre":
            r["pcre"].append(v.strip('"'))
        elif k == "flags":
            r["flags"] = v.split(",")[0]
        elif k == "classtype":
            r["severity"] = CLASS_SEV.get(v, "med")
        elif k == "metadata":
            mm = re.search(r"mitre_technique_id\s+(T\d+(?:\.\d+)?)", v)
            if mm:
                r["mitre"] = mm.group(1)
        elif k in ("rev", "reference", "priority", "gid", "sid"):
            pass
        else:
            ignored.append(k)
    return (r if r["id"] and (r["content"] or r["pcre"] or r["flags"]) else None), sorted(set(ignored))


def _pcre(x: str):
    """Compile a Suricata-style /pattern/flags string."""
    fl = 0
    if x.startswith("/") and x.rfind("/") > 0:
        i = x.rfind("/")
        x, mods = x[1:i], x[i + 1:]
        fl = (re.I if "i" in mods else 0) | (re.S if "s" in mods else 0) | (re.M if "m" in mods else 0)
    return re.compile(x, fl)


class RuleEngine(Detector):
    name = "Signature"
    mitre = ""
    description = "YAML signature rules and imported Suricata-rule subset, hot-reloadable."

    def __init__(self, path: Path):
        super().__init__()
        self.path, self.mtime, self.rules, self.hits = Path(path), 0.0, [], {}
        self._lock = threading.Lock()
        self.load()

    def load(self):
        with self._lock:
            if not self.path.exists():
                return
            self.mtime = self.path.stat().st_mtime
            data = yaml.safe_load(self.path.read_text()) or []
            self.rules = [self._compile(r) for r in data]

    @staticmethod
    def _compile(r):
        r = dict(r)
        r.setdefault("enabled", True); r.setdefault("source", "LayerWatch"); r.setdefault("nocase", False)
        r["_c"] = [decode_content(c) for c in r.get("content", [])]
        if r["nocase"]:
            r["_c"] = [c.lower() for c in r["_c"]]
        r["_p"] = [_pcre(x) for x in r.get("pcre", [])]
        return r

    def maybe_reload(self):
        try:
            if self.path.exists() and self.path.stat().st_mtime != self.mtime:
                self.load()
        except Exception:
            pass

    def save(self):
        with self._lock:
            out = [{k: v for k, v in r.items() if not k.startswith("_")} for r in self.rules]
            self.path.write_text(yaml.safe_dump(out, sort_keys=False))
            self.mtime = self.path.stat().st_mtime

    def set_enabled(self, rid: int, on: bool) -> bool:
        for r in self.rules:
            if r["id"] == rid:
                r["enabled"] = on
                self.save()
                return True
        return False

    def add_imported(self, text: str) -> dict:
        added, skipped, ignored = 0, 0, set()
        ids = {r["id"] for r in self.rules}
        for ln in text.splitlines():
            r, ign = parse_suricata(ln)
            ignored.update(ign)
            if r and r["id"] not in ids:
                try:
                    if any(len(x) > 300 for x in r["pcre"]):
                        raise ValueError("pcre too long")
                    self.rules.append(self._compile(r))        # bad hex content / invalid regex is skipped, never a 500
                except (ValueError, re.error):
                    skipped += 1
                    continue
                ids.add(r["id"]); added += 1
            elif ln.strip() and not ln.startswith("#"):
                skipped += 1
        self.save()
        return {"added": added, "skipped": skipped, "ignored_options": sorted(ignored)}

    @staticmethod
    def _proto_ok(rule_proto, pp):
        rp = (rule_proto or "ip").lower()
        return rp == "ip" or (rp == "tcp" and pp in TCPFAM) or (rp == "udp" and pp in UDPFAM) or rp == pp.lower()

    def on_packet(self, p, ctx):
        if not self.rules:
            return []
        out = []
        for r in self.rules:
            if not r["enabled"] or not self._proto_ok(r.get("proto"), p.proto):
                continue
            dp = r.get("dport")
            if dp and p.dport not in dp and p.sport not in dp:
                continue
            fl = r.get("flags")
            if fl and not all(c in p.flags for c in fl.replace("+", "")):
                continue
            data = p.payload.lower() if r["nocase"] else p.payload
            if r["_c"] and not all(c in data for c in r["_c"]):
                continue
            if r["_p"] and not all(x.search(p.payload.decode("latin-1")) for x in r["_p"]):
                continue
            if not (r["_c"] or r["_p"] or fl):
                continue
            self.hits[r["id"]] = self.hits.get(r["id"], 0) + 1
            out.append(self.f(p, r["name"], r.get("severity", "med"), mitre=r.get("mitre", ""), incremental=True,
                              evidence={"sid": r["id"], "rule_source": r.get("source", "")}))
        return out
