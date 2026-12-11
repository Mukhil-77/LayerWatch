"""Runtime configuration: environment for deployment, JSON file for UI-editable settings."""
import ipaddress, json, os
from pathlib import Path
from pydantic import BaseModel, Field

DATA_DIR = Path(os.environ.get("LW_DATA_DIR", Path(__file__).resolve().parents[2] / "data"))
DEFAULT_TH = {
    "scan_ports": 30, "sweep_hosts": 20, "scan_window": 10,
    "brute_attempts": 10, "brute_window": 60,
    "syn_flood": 300, "udp_flood": 500, "icmp_flood": 200, "amp_resp": 30, "flood_window": 5,
    "dns_entropy": 3.4, "dns_min_label": 16, "dns_hits": 5, "dns_txt_per_min": 15,
    "beacon_events": 8, "beacon_jitter": 0.12, "beacon_min_interval": 2,
    "exfil_mb": 20, "exfil_window": 300, "arp_sweep": 30, "arp_gratuitous": 10, "frag_per_10s": 20,
    "web_hits_alert": 1, "nxdomain_per_min": 20, "dhcp_discover": 30, "mac_flood": 200, "lateral_learn_s": 120, "storm_incidents": 50,
    "slow_scan_ports": 100, "slow_scan_window": 600, "brute_slow_attempts": 60, "brute_dist_sources": 15, "brute_dist_attempts": 60,
    "dns_unique_per_min": 60,
}


class Settings(BaseModel):
    home_net: list[str] = Field(default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    thresholds: dict[str, float] = Field(default_factory=lambda: dict(DEFAULT_TH))
    disabled_detectors: list[str] = Field(default_factory=list)
    critical_assets: dict[str, float] = Field(default_factory=lambda: {"10.0.0.5": 1.4, "10.0.0.80": 1.3, "10.0.0.31": 1.3})
    trusted_sources: list[str] = Field(default_factory=list)   # NAT gateways, proxies, authorised scanners: never flagged as scanners/brute-forcers
    dhcp_servers: list[str] = Field(default_factory=list)   # trusted DHCP servers; empty = learn the first one seen
    never_block: list[str] = Field(default_factory=lambda: ["10.0.0.1", "10.0.0.5"])
    suppress: list[dict] = Field(default_factory=list)   # {"detector":..,"src":..,"dst":..}
    retention_days: int = 30
    active_response: bool = False
    notify_min_severity: str = "high"
    webhook_url: str = ""
    slack_url: str = ""
    telegram_token: str = ""
    telegram_chat: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_from: str = "layerwatch@localhost"
    smtp_to: list[str] = Field(default_factory=list)       # password comes from LW_SMTP_PASS, never from settings.json
    rolling_pcap: bool = False
    rolling_max_mb: int = 100
    rolling_keep: int = 24
    bpf: str = ""
    iface: str = ""

    def networks(self):
        return [ipaddress.ip_network(n, strict=False) for n in self.home_net]


class Env:
    mode = os.environ.get("LW_MODE", "demo")                    # demo|live|pcap|securityonion|elastic
    secret = os.environ.get("LW_SECRET", "")
    demo_password = os.environ.get("LW_DEMO_PASSWORD", "demo")
    eve = os.environ.get("LW_EVE_GLOB", "/nsm/suricata/eve*.json")
    zeek = os.environ.get("LW_ZEEK_DIR", "/nsm/zeek/logs/current")
    es_url = os.environ.get("LW_ES_URL", "")
    es_index = os.environ.get("LW_ES_INDEX", "*:so-*")
    es_user = os.environ.get("LW_ES_USER", "")
    es_pass = os.environ.get("LW_ES_PASS", "")
    es_verify = os.environ.get("LW_ES_VERIFY", "true").lower() != "false"
    demo_speed = float(os.environ.get("LW_DEMO_SPEED", "1"))


def load_settings() -> Settings:
    p = DATA_DIR / "settings.json"
    if p.exists():
        try:
            s = Settings(**json.loads(p.read_text()))
            s.thresholds = {**DEFAULT_TH, **s.thresholds}
            return s
        except Exception:
            pass
    return Settings()


def save_settings(s: Settings) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "settings.json").write_text(s.model_dump_json(indent=2))
