"""Scheduled PDF reports: generate on a schedule, store under data/reports, optionally e-mail."""
import time
from pathlib import Path
from . import reports
from .notify import send_email

PERIOD = ("hourly", "daily", "weekly", "monthly")


def last_due(freq: str, hour: int, now: float) -> float:
    """Epoch of the most recent scheduled moment at or before `now` (UTC)."""
    t = time.gmtime(now)
    day0 = now - (t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec)
    if freq == "hourly":
        return now - (t.tm_min * 60 + t.tm_sec)
    at = day0 + hour * 3600
    if freq == "daily":
        return at if now >= at else at - 86400
    if freq == "weekly":                                   # Mondays
        at -= t.tm_wday * 86400
        return at if now >= at else at - 7 * 86400
    if freq == "monthly":                                  # 1st of the month
        at -= (t.tm_mday - 1) * 86400
        if now >= at:
            return at
        prev = time.gmtime(at - 86400)
        return at - prev.tm_mday * 86400
    raise ValueError(freq)


def generate(hub, sched: dict, now: float | None = None) -> dict:
    now = now or time.time()
    out = Path(hub.data_dir) / "reports"
    out.mkdir(parents=True, exist_ok=True)
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in sched["name"])[:40]
    path = out / f"{safe}-{time.strftime('%Y%m%d-%H%M', time.gmtime(now))}.pdf"
    data = reports.pdf(hub, int(sched["range_hours"]))
    path.write_bytes(data)
    fid = hub.store.add_report_file(path.name, path, sched.get("id"), len(data))
    return {"id": fid, "name": path.name, "path": path, "size": len(data), "bytes": data}


async def run_due(hub, now: float | None = None) -> list[dict]:
    import asyncio
    now = now or time.time()
    done = []
    for s in hub.store.list_schedules():
        if not s["enabled"] or s["last_run"] >= last_due(s["frequency"], s["hour"], now):
            continue
        hub.store.update_schedule(s["id"], last_run=now)
        rep = generate(hub, s, now)
        sent = 0
        if s["recipients"]:
            sent = await asyncio.to_thread(send_email, hub.s, f"LayerWatch report: {s['name']}",
                                           f"Attached: {rep['name']} (last {s['range_hours']} h).", s["recipients"],
                                           [(rep["name"], rep["bytes"], "application/pdf")])
        hub.store.audit("scheduler", "report.generated", f"{s['name']} -> {rep['name']} emailed={sent}")
        done.append({"schedule": s["id"], "file": rep["name"], "emailed": sent})
    return done
