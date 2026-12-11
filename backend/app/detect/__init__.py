from .behaviour import (PortScan, BruteForce, Flood, DnsAnomaly, Beacon, Exfil, ArpDetector, Cleartext, WebAttack,
                        TlsWeak, PacketAnomaly)
from .intel import Intel, IntelMatch
from .network import NxDomain, DhcpAbuse, MacFlood, VlanHopping, Bogon, Lateral, Ja3Match
from .rules import RuleEngine


def build(intel: Intel, rules: RuleEngine):
    return [PortScan(), BruteForce(), Flood(), DnsAnomaly(), Beacon(), Exfil(), ArpDetector(), Cleartext(), WebAttack(),
            TlsWeak(), PacketAnomaly(), IntelMatch(intel), Ja3Match(intel), NxDomain(), DhcpAbuse(), MacFlood(),
            VlanHopping(), Bogon(), Lateral(), rules]
