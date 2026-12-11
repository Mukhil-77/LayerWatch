"""SQLite (WAL) persistence: alerts, comments, audit log, users, per-minute rollups."""
import hashlib, hmac, json, os, sqlite3, threading, time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, ts REAL, last REAL, severity TEXT, name TEXT, detector TEXT,
  source TEXT, src TEXT, dst TEXT, mitre TEXT, count INTEGER, status TEXT, score INTEGER, confidence REAL,
  community_id TEXT, assignee TEXT, evidence TEXT);
CREATE INDEX IF NOT EXISTS ix_alert_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT, ts REAL, user TEXT, text TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, user TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw TEXT, role TEXT, created REAL);
CREATE TABLE IF NOT EXISTS queries(id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT, name TEXT, query TEXT, scope TEXT, created REAL);
CREATE TABLE IF NOT EXISTS schedules(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, range_hours INTEGER, frequency TEXT, hour INTEGER,
  recipients TEXT, enabled INTEGER, last_run REAL, created REAL, user TEXT);
CREATE TABLE IF NOT EXISTS report_files(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, name TEXT, path TEXT, schedule_id INTEGER, size INTEGER);
CREATE TABLE IF NOT EXISTS rollup(minute INTEGER PRIMARY KEY, packets INTEGER, bytes INTEGER, alerts INTEGER);
"""


def hash_pw(pw: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return salt.hex() + "$" + h.hex()


def check_pw(pw: str, stored: str) -> bool:
    salt, h = stored.split("$")
    return hmac.compare_digest(hash_pw(pw, bytes.fromhex(salt)).split("$")[1], h)


class Store:
    def __init__(self, path: str | Path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    # alerts
    def upsert_alert(self, a: dict):
        with self.lock:
            self.db.execute(
                "INSERT INTO alerts VALUES(:id,:ts,:last,:severity,:name,:detector,:source,:src,:dst,:mitre,:count,:status,"
                ":score,:confidence,:community_id,:assignee,:evidence) ON CONFLICT(id) DO UPDATE SET last=:last,count=:count,"
                "severity=:severity,score=:score,status=:status,assignee=:assignee,evidence=:evidence",
                {**a, "evidence": json.dumps(a.get("evidence", {}))})
            self.db.commit()

    def list_alerts(self, severity=None, status=None, since=None, limit=500):
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        for col, v in (("severity", severity), ("status", status)):
            if v:
                sql += f" AND {col}=?"; args.append(v)
        if since:
            sql += " AND last>=?"; args.append(since)
        sql += " ORDER BY last DESC LIMIT ?"; args.append(limit)
        rows = self.q(sql, args)
        for r in rows:
            r["evidence"] = json.loads(r["evidence"] or "{}")
        return rows

    def get_alert(self, aid):
        r = self.q("SELECT * FROM alerts WHERE id=?", (aid,))
        if r:
            r[0]["evidence"] = json.loads(r[0]["evidence"] or "{}")
            r[0]["comments"] = self.q("SELECT ts,user,text FROM comments WHERE alert_id=? ORDER BY ts", (aid,))
        return r[0] if r else None

    def add_comment(self, aid, user, text):
        self.x("INSERT INTO comments(alert_id,ts,user,text) VALUES(?,?,?,?)", (aid, time.time(), user, text[:2000]))

    def next_alert_no(self) -> int:
        r = self.q("SELECT COUNT(*) c FROM alerts")
        return r[0]["c"] + 1

    # audit + users
    def audit(self, user, action, detail=""):
        self.x("INSERT INTO audit(ts,user,action,detail) VALUES(?,?,?,?)", (time.time(), user, action, str(detail)[:500]))

    def get_user(self, name):
        r = self.q("SELECT * FROM users WHERE username=?", (name,))
        return r[0] if r else None

    def add_user(self, name, pw, role):
        self.x("INSERT OR REPLACE INTO users VALUES(?,?,?,?)", (name, hash_pw(pw), role, time.time()))

    def list_users(self):
        return self.q("SELECT username,role,created FROM users ORDER BY username")

    # rollups
    def add_rollup(self, minute, packets, nbytes, alerts):
        self.x("INSERT INTO rollup VALUES(?,?,?,?) ON CONFLICT(minute) DO UPDATE SET packets=packets+?,bytes=bytes+?,alerts=alerts+?",
               (minute, packets, nbytes, alerts, packets, nbytes, alerts))

    def rollups(self, since_minute):
        return self.q("SELECT * FROM rollup WHERE minute>=? ORDER BY minute", (since_minute,))

    # saved hunt queries
    def add_query(self, user, name, query, scope):
        return self.x("INSERT INTO queries(user,name,query,scope,created) VALUES(?,?,?,?,?)", (user, name[:80], query[:500], scope, time.time())).lastrowid

    def list_queries(self):
        return self.q("SELECT id,user,name,query,scope FROM queries ORDER BY id DESC LIMIT 200")

    def delete_query(self, qid, user, is_admin):
        r = self.q("SELECT user FROM queries WHERE id=?", (qid,))
        if not r or (r[0]["user"] != user and not is_admin):
            return False
        self.x("DELETE FROM queries WHERE id=?", (qid,))
        return True

    # report schedules + generated files
    def add_schedule(self, name, hours, freq, hour, recipients, user):
        now = time.time()
        return self.x("INSERT INTO schedules(name,range_hours,frequency,hour,recipients,enabled,last_run,created,user) VALUES(?,?,?,?,?,1,?,?,?)",
                      (name[:80], hours, freq, hour, ",".join(recipients), now, now, user)).lastrowid

    def list_schedules(self):
        rows = self.q("SELECT * FROM schedules ORDER BY id")
        for r in rows:
            r["recipients"] = [x for x in (r["recipients"] or "").split(",") if x]
            r["enabled"] = bool(r["enabled"])
        return rows

    def update_schedule(self, sid, **kw):
        if "enabled" in kw:
            self.x("UPDATE schedules SET enabled=? WHERE id=?", (int(kw["enabled"]), sid))
        if "last_run" in kw:
            self.x("UPDATE schedules SET last_run=? WHERE id=?", (kw["last_run"], sid))

    def delete_schedule(self, sid):
        return self.x("DELETE FROM schedules WHERE id=?", (sid,)).rowcount > 0

    def add_report_file(self, name, path, sid, size):
        return self.x("INSERT INTO report_files(ts,name,path,schedule_id,size) VALUES(?,?,?,?,?)", (time.time(), name, str(path), sid, size)).lastrowid

    def list_report_files(self):
        return self.q("SELECT id,ts,name,schedule_id,size FROM report_files ORDER BY id DESC LIMIT 100")

    def get_report_file(self, fid):
        r = self.q("SELECT * FROM report_files WHERE id=?", (fid,))
        return r[0] if r else None

    def prune_alerts(self, before_ts: float, max_rows: int = 500_000) -> int:
        """Retention: drop alerts (and their comments) older than the cutoff, and cap the table at max_rows."""
        n = self.x("DELETE FROM alerts WHERE last < ?", (before_ts,)).rowcount
        extra = self.q("SELECT COUNT(*) c FROM alerts")[0]["c"] - max_rows
        if extra > 0:
            n += self.x("DELETE FROM alerts WHERE id IN (SELECT id FROM alerts ORDER BY last ASC LIMIT ?)", (extra,)).rowcount
        self.x("DELETE FROM comments WHERE alert_id NOT IN (SELECT id FROM alerts)")
        return n
