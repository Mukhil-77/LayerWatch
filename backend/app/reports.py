import io, time
from collections import Counter


def summary(hub, hours: int = 24) -> dict:
    since = hub.ref_time() - hours * 3600
    al = hub.store.list_alerts(since=since, limit=2000)
    sev = Counter(a["severity"] for a in al)
    top = sorted(al, key=lambda a: (-a["score"], -a["count"]))[:10]
    return {"hours": hours, "generated": time.time(), "incidents": len(al), "by_severity": dict(sev),
            "hosts_affected": len({ip for a in al for ip in (a["src"], a["dst"]) if hub.ctx.internal(ip)}),
            "top_incidents": [{k: a[k] for k in ("id", "severity", "name", "src", "dst", "mitre", "score", "count", "status")} for a in top],
            "packets": hub.total_packets, "bytes": hub.total_bytes,
            "recommendations": _recs(al)}


def _recs(al):
    names = " ".join(a["name"].lower() for a in al)
    r = []
    if "brute force" in names:
        r.append("Enforce key-based SSH and rate-limit authentication from untrusted networks.")
    if "scan" in names:
        r.append("Block scanning sources at the perimeter after confirming they are not authorised testers.")
    if "tunnelling" in names or "dns" in names:
        r.append("Restrict outbound DNS to your resolvers and review the flagged domains.")
    if "outbound transfer" in names:
        r.append("Investigate the large outbound transfer host and review DLP controls.")
    if "cleartext" in names:
        r.append("Replace cleartext protocols (FTP, Telnet, HTTP Basic) with encrypted equivalents.")
    return r or ["No action needed. Keep monitoring."]


def pdf(hub, hours: int = 24) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    s, st = summary(hub, hours), getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="LayerWatch report")
    el = [Paragraph("LayerWatch NIDS: executive summary", st["Title"]),
          Paragraph(f"Last {hours} hours · generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}", st["Normal"]), Spacer(1, 12)]
    k = [["Incidents", "Critical", "High", "Hosts affected"],
         [s["incidents"], s["by_severity"].get("crit", 0), s["by_severity"].get("high", 0), s["hosts_affected"]]]
    t = Table(k); t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4C5DF0")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                         ("GRID", (0, 0), (-1, -1), .5, colors.lightgrey), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    el += [t, Spacer(1, 14), Paragraph("Top incidents", st["Heading2"])]
    rows = [["ID", "Severity", "Incident", "Source", "Score"]] + [[a["id"], a["severity"], a["name"][:48], a["src"][:20], a["score"]] for a in s["top_incidents"]]
    t = Table(rows, repeatRows=1); t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.lightgrey), ("FONTSIZE", (0, 0), (-1, -1), 8),
                                                          ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF9"))]))
    el += [t, Spacer(1, 14), Paragraph("Recommendations", st["Heading2"])]
    el += [Paragraph("• " + r, st["Normal"]) for r in s["recommendations"]]
    doc.build(el)
    return buf.getvalue()
