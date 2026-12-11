"""Normalised schemas shared by every source (UTC epoch seconds everywhere)."""
import re
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator

_SWAP = str.maketrans({"<": "\u2039", ">": "\u203a", "&": "\uff06", '"': "\u2033", "'": "\u2032", "`": "\u2032"})
_CTRL = re.compile(r"[^\x20-\x7e\u00a0-\uffff]")


def clean(v, maxlen: int = 200):
    """Make attacker-influenced text safe to display: no control characters, no HTML metacharacters (they are swapped for
    look-alike angle/quote characters), bounded length. Applied to every alert text field; the UI also escapes everything."""
    if isinstance(v, str):
        return _CTRL.sub("?", v).translate(_SWAP)[:maxlen]
    if isinstance(v, dict):
        return {str(clean(k, 60)): clean(x) for k, x in list(v.items())[:40]}
    if isinstance(v, (list, tuple)):
        return [clean(x) for x in list(v)[:40]]
    return v


Sev = Literal["crit", "high", "med", "low", "info"]
Status = Literal["New", "Investigating", "Resolved", "False positive"]


class Packet(BaseModel):
    no: int
    ts: float
    src: str
    dst: str
    sport: int | None = None
    dport: int | None = None
    proto: str                     # TCP UDP ICMP ARP DNS HTTP TLS ...
    app: str = ""
    length: int
    flags: str = ""
    ttl: int | None = None
    info: str = ""
    smac: str = ""
    dmac: str = ""
    community_id: str = ""
    threat: bool = False
    payload: bytes = Field(default=b"", exclude=True)   # attacker-controlled: never rendered raw
    meta: dict[str, Any] = Field(default_factory=dict, exclude=True)

    def wire(self) -> list:
        """Compact row for the WebSocket feed."""
        return [self.no, round(self.ts, 3), self.src, self.dst, self.sport, self.dport,
                self.proto, self.length, self.flags, self.info, int(self.threat), self.community_id]


class Flow(BaseModel):
    id: str                        # Community ID
    src: str
    dst: str
    sport: int | None = None
    dport: int | None = None
    proto: str
    app: str = ""
    state: str = "ACTIVE"
    packets: int = 0
    bytes: int = 0
    first: float = 0
    last: float = 0
    risk: int = 0
    country: str | None = None
    asn: str | None = None


class Alert(BaseModel):
    id: str = ""
    ts: float
    last: float = 0
    severity: Sev
    name: str
    detector: str
    source: str = "LayerWatch"     # LayerWatch | Suricata | Zeek | Elastic
    src: str
    dst: str = ""
    mitre: str = ""
    count: int = 1
    status: Status = "New"
    score: int = 0
    confidence: float = 1.0
    community_id: str = ""
    assignee: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", "src", "dst", "detector", "source", "mitre", mode="after", check_fields=False)
    @classmethod
    def _safe_text(cls, v):
        return clean(v, 160)

    @field_validator("evidence", mode="after")
    @classmethod
    def _safe_evidence(cls, v):
        return clean(v)



class Host(BaseModel):
    ip: str
    role: str = "Host"
    first_seen: float = 0
    last_seen: float = 0
    bytes: int = 0
    packets: int = 0
    risk: int = 0
    services: list[int] = Field(default_factory=list)
    country: str | None = None
    os: str = ""


class Finding(BaseModel):
    """What a detector returns; the hub turns it into / merges it with an Alert."""
    detector: str
    name: str
    severity: Sev
    mitre: str
    src: str
    dst: str = ""
    ts: float
    count: int = 1
    incremental: bool = False      # True: add `count` to an existing incident instead of replacing
    confidence: float = 1.0
    community_id: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", "src", "dst", "detector", "source", "mitre", mode="after", check_fields=False)
    @classmethod
    def _safe_text(cls, v):
        return clean(v, 160)

    @field_validator("evidence", mode="after")
    @classmethod
    def _safe_evidence(cls, v):
        return clean(v)
