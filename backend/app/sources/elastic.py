"""Optional Elasticsearch / Security Onion SOC datastore poller (best effort: verify index and field names on your box)."""
import asyncio, time
import httpx
from .base import Source
from ..hub import SourceError
from ..schemas import Alert
from .securityonion import iso_ts


def _get(d: dict, path: str):
    if path in d:
        return d[path]
    cur = d
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def map_es_hit(s: dict):
    name = _get(s, "rule.name") or _get(s, "signature")
    if not name:
        return None
    sev = {"1": "high", "2": "med", "3": "low", "high": "high", "medium": "med", "low": "low", "critical": "crit"}.get(
        str(_get(s, "event.severity_label") or _get(s, "event.severity") or "2").lower(), "med")
    try:
        ts = iso_ts(str(_get(s, "@timestamp")).replace("Z", "+00:00"))
    except Exception:
        ts = time.time()
    return Alert(ts=ts, last=ts, severity=sev, name=str(name), detector="Elastic", source="Elastic",
                 src=str(_get(s, "source.ip") or ""), dst=str(_get(s, "destination.ip") or ""),
                 mitre=str((_get(s, "threat.technique.id") or [""])[0] if isinstance(_get(s, "threat.technique.id"), list) else _get(s, "threat.technique.id") or ""),
                 community_id=str(_get(s, "network.community_id") or ""), evidence={"rule_uuid": _get(s, "rule.uuid")})


class ElasticsearchSource(Source):
    kind = "elastic"
    label = "Elasticsearch / Security Onion"

    def __init__(self, url, index="*:so-*", user="", password="", verify=True, query='event.module:suricata AND event.dataset:alert',
                 transport=None):
        self.url, self.index, self.auth = url.rstrip("/"), index, (user, password) if user else None
        self.verify, self.query, self.transport, self.seen, self.err = verify, query, transport, 0, ""

    async def run(self, hub):
        if not self.url:
            raise SourceError("LW_ES_URL is not set")
        last = "now-5m"
        async with httpx.AsyncClient(auth=self.auth, verify=self.verify, timeout=15, transport=self.transport) as c:
            while True:
                body = {"size": 500, "sort": [{"@timestamp": "asc"}], "query": {"bool": {
                    "must": [{"query_string": {"query": self.query}}], "filter": [{"range": {"@timestamp": {"gt": last}}}]}}}
                try:
                    r = await c.post(f"{self.url}/{self.index}/_search", json=body)
                    r.raise_for_status()
                    hits = r.json().get("hits", {}).get("hits", [])
                    for h in hits:
                        a = map_es_hit(h.get("_source", {}))
                        if a:
                            hub.push(a); self.seen += 1
                        last = h.get("_source", {}).get("@timestamp", last)
                    self.err = ""
                except httpx.HTTPError as e:
                    self.err = str(e)
                await asyncio.sleep(5)

    def status(self):
        return {"kind": self.kind, "label": self.label, "events": self.seen, "error": self.err}
