"""GeoIP / ASN lookup. Uses a GeoLite2 or DB-IP .mmdb if LW_GEOIP_DB is set and
maxminddb is installed; otherwise a tiny built-in table used only for demo data."""
import ipaddress, os
try:
    import maxminddb
except Exception:  # optional
    maxminddb = None
_DEMO = {  # prefix -> (country code, country, lat, lon)
 "185.220.": ("NL", "Netherlands", 52.4, 4.9), "45.155.": ("RU", "Russia", 55.7, 37.6),
 "198.51.": ("US", "United States", 39.0, -77.0), "91.214.": ("UA", "Ukraine", 50.4, 30.5),
 "103.41.": ("CN", "China", 39.9, 116.4), "8.8.": ("US", "United States", 37.4, -122.1),
}
_reader = None
def _db():
    global _reader
    p = os.environ.get("LW_GEOIP_DB")
    if _reader is None and p and maxminddb and os.path.exists(p):
        _reader = maxminddb.open_database(p)
    return _reader
def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
    except ValueError:
        return True
def lookup(ip: str) -> dict | None:
    if is_private(ip):
        return None
    r = _db()
    if r:
        d = r.get(ip) or {}
        c = d.get("country", {})
        loc = d.get("location", {})
        return {"cc": c.get("iso_code", "??"), "country": c.get("names", {}).get("en", "Unknown"),
                "lat": loc.get("latitude"), "lon": loc.get("longitude")}
    for pre, (cc, name, lat, lon) in _DEMO.items():
        if ip.startswith(pre):
            return {"cc": cc, "country": name, "lat": lat, "lon": lon}
    return {"cc": "??", "country": "Unknown", "lat": None, "lon": None}
