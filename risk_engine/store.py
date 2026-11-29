"""Login history store (SQLite). Use ':memory:' for simulations."""
from __future__ import annotations

import json
import sqlite3
import threading

OUTCOMES = ("success", "fail_password", "fail_mfa", "denied")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ts REAL NOT NULL,
    ip TEXT NOT NULL,
    country TEXT, city TEXT, lat REAL, lon REAL, local_hour INTEGER,
    device_id TEXT, browser TEXT, os TEXT,
    outcome TEXT NOT NULL,
    network TEXT
);
CREATE INDEX IF NOT EXISTS ix_user_ts ON events(username, ts);
CREATE INDEX IF NOT EXISTS ix_ip_ts ON events(ip, ts);

-- One row per risk assessment, for the monitoring dashboard.
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    username TEXT NOT NULL, ip TEXT NOT NULL,
    device_id TEXT, browser TEXT, os TEXT,
    country TEXT, city TEXT, category TEXT,
    score REAL NOT NULL, level TEXT NOT NULL, action TEXT NOT NULL,
    signals TEXT NOT NULL, reasons TEXT NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    outcome TEXT              -- filled in later from the Keycloak event
);
CREATE INDEX IF NOT EXISTS ix_dec_ts ON decisions(ts);

-- Analyst blocklist: a matching login is always CRITICAL -> denied.
CREATE TABLE IF NOT EXISTS blocks (
    kind TEXT NOT NULL CHECK (kind IN ('device', 'ip', 'user')),
    value TEXT NOT NULL,
    reason TEXT,
    created_ts REAL NOT NULL,
    PRIMARY KEY (kind, value)
);

-- Audit trail: who did what on the dashboard, and when (never purged by retention).
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    via TEXT,
    action TEXT NOT NULL,
    kind TEXT, value TEXT, reason TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit(ts);

-- Dashboard notifications: blocked malicious IPs / devices, user reports, new-device alerts.
-- Repeats of the same event (kind + key) within 10 minutes are merged into one row (count).
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,          -- first occurrence
    last_ts REAL NOT NULL,     -- latest occurrence
    severity TEXT NOT NULL,    -- high | medium | info
    kind TEXT NOT NULL,
    dedupe_key TEXT,
    title TEXT NOT NULL,
    detail TEXT,
    username TEXT, ip TEXT, device_id TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_note_last ON notifications(last_ts);

-- "Was this you?" alerts sent to users after a sign-in from a new device.
CREATE TABLE IF NOT EXISTS device_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    username TEXT NOT NULL, email TEXT,
    ip TEXT, country TEXT, city TEXT, tz_offset REAL,
    device_id TEXT, browser TEXT, os TEXT,
    status TEXT NOT NULL DEFAULT 'open',   -- open | confirmed | reported
    answered_ts REAL,
    mailed INTEGER NOT NULL DEFAULT 0
);

-- Self-registered accounts and their approval (see registration.py).
CREATE TABLE IF NOT EXISTS registrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    username TEXT NOT NULL, email TEXT,
    ip TEXT NOT NULL, device_id TEXT, browser TEXT, os TEXT,
    country TEXT, city TEXT, category TEXT,
    score REAL NOT NULL, signals TEXT NOT NULL, reasons TEXT NOT NULL,
    status TEXT NOT NULL,          -- approved | pending | blocked
    decided_by TEXT,               -- 'risk engine' or the administrator
    decided_ts REAL, note TEXT
);
CREATE INDEX IF NOT EXISTS ix_reg_user ON registrations(username);
CREATE INDEX IF NOT EXISTS ix_reg_ip_ts ON registrations(ip, ts);

-- Sign-ins that failed at the password step (wrong password or unknown username). They never reach
-- the risk assessment, so they have no score; kept for the dashboard's Logs and failure alerts.
CREATE TABLE IF NOT EXISTS failed_logins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    username TEXT NOT NULL, ip TEXT NOT NULL,
    country TEXT, city TEXT, category TEXT,
    error TEXT                     -- Keycloak error, e.g. invalid_user_credentials, user_not_found
);
CREATE INDEX IF NOT EXISTS ix_fail_ts ON failed_logins(ts);
CREATE INDEX IF NOT EXISTS ix_fail_ip_ts ON failed_logins(ip, ts);
"""

BLOCK_KINDS = ("device", "ip", "user")
_DEC_FILTERS = {"username": "username", "ip": "ip", "device_id": "device_id", "level": "level",
                "action": "action", "outcome": "outcome"}


class EventStore:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(_SCHEMA)
            cols = {r[1] for r in self._db.execute("PRAGMA table_info(events)")}
            if "network" not in cols:   # database created by an older version
                self._db.execute("ALTER TABLE events ADD COLUMN network TEXT")
            self._db.execute("CREATE INDEX IF NOT EXISTS ix_user_net ON events(username, network)")
            # Older versions labelled blocked logins HIGH; every denied login is CRITICAL now.
            self._db.execute("UPDATE decisions SET level = 'CRITICAL' WHERE action = 'deny' AND level = 'HIGH'")
            self._db.commit()

    def close(self):
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def add(self, *, username, ts, ip, geo, device_id, browser, os, outcome, local_hour):
        if outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome {outcome!r}")
        with self._lock:
            self._db.execute(
                "INSERT INTO events(username, ts, ip, country, city, lat, lon, local_hour,"
                " device_id, browser, os, outcome, network) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (username, ts, ip, geo.country, geo.city, geo.lat, geo.lon, local_hour,
                 device_id, browser, os, outcome, geo.network))
            self._db.commit()

    def _q(self, sql, args):
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def success_count(self, user, before):
        return self._q("SELECT COUNT(*) c FROM events WHERE username=? AND outcome='success' AND ts<?",
                       (user, before))[0]["c"]

    def known_devices(self, user, before):
        rows = self._q("SELECT DISTINCT device_id, browser, os FROM events "
                       "WHERE username=? AND outcome='success' AND ts<?", (user, before))
        return [(r["device_id"], r["browser"], r["os"]) for r in rows]

    def known_places(self, user, before):
        rows = self._q("SELECT DISTINCT country, city FROM events "
                       "WHERE username=? AND outcome='success' AND ts<?", (user, before))
        return {(r["country"], r["city"]) for r in rows}

    def known_network(self, user, network, before) -> bool:
        """Has the user logged in successfully from this network block before?"""
        return bool(self._q("SELECT 1 FROM events WHERE username=? AND network=? AND outcome='success' AND ts<? LIMIT 1",
                            (user, network, before)))

    def last_success(self, user, before):
        rows = self._q("SELECT * FROM events WHERE username=? AND outcome='success' AND ts<? "
                       "ORDER BY ts DESC LIMIT 1", (user, before))
        return rows[0] if rows else None

    def usual_hours(self, user, before):
        rows = self._q("SELECT DISTINCT local_hour h FROM events "
                       "WHERE username=? AND outcome='success' AND ts<?", (user, before))
        return {r["h"] for r in rows}

    def account_failures(self, user, since, before):
        return self._q("SELECT COUNT(*) c FROM events WHERE username=? AND outcome!='success' "
                       "AND ts>=? AND ts<?", (user, since, before))[0]["c"]

    def ip_failed_accounts(self, ip, since, before):
        return self._q("SELECT COUNT(DISTINCT username) c FROM events WHERE ip=? AND outcome!='success' "
                       "AND ts>=? AND ts<?", (ip, since, before))[0]["c"]

    # ------------------------------------------------------------ decisions
    def add_decision(self, *, ts, username, ip, device_id, browser, os, geo, score, level, action,
                     signals, reasons, blocked=False) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO decisions(ts, username, ip, device_id, browser, os, country, city, category,"
                " score, level, action, signals, reasons, blocked) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, username, ip, device_id, browser, os, geo.country, geo.city, geo.category,
                 score, level, action, json.dumps(signals), json.dumps(reasons), int(blocked)))
            self._db.commit()
            return cur.lastrowid

    def set_decision_outcome(self, decision_id: int, outcome: str):
        with self._lock:
            self._db.execute("UPDATE decisions SET outcome=? WHERE id=?", (outcome, decision_id))
            self._db.commit()

    def decisions(self, *, since=None, until=None, search=None, limit=500, **filters) -> list[dict]:
        """Newest first. filters: exact match on username/ip/device_id/level/action/outcome.
        search: substring over user, IP, device, location and reasons."""
        where, args = [], []
        if since is not None:
            where.append("ts>=?"); args.append(since)
        if until is not None:
            where.append("ts<?"); args.append(until)
        for k, v in filters.items():
            if v not in (None, ""):
                if k not in _DEC_FILTERS:
                    raise ValueError(f"unknown filter {k!r}")
                where.append(f"{_DEC_FILTERS[k]}=?"); args.append(v)
        if search:
            where.append("(username LIKE ? OR ip LIKE ? OR IFNULL(device_id,'') LIKE ? OR IFNULL(city,'') LIKE ?"
                         " OR IFNULL(country,'') LIKE ? OR reasons LIKE ?)")
            args += [f"%{search}%"] * 6
        sql = "SELECT * FROM decisions" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY ts DESC, id DESC LIMIT ?"
        rows = self._q(sql, (*args, int(limit)))
        out = []
        for r in rows:
            d = dict(r)
            d["signals"], d["reasons"], d["blocked"] = json.loads(d["signals"]), json.loads(d["reasons"]), bool(d["blocked"])
            out.append(d)
        return out

    def events_for(self, *, username=None, ip=None, device_id=None, limit=200) -> list[dict]:
        where, args = [], []
        for col, v in (("username", username), ("ip", ip), ("device_id", device_id)):
            if v:
                where.append(f"{col}=?"); args.append(v)
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY ts DESC, id DESC LIMIT ?"
        return [dict(r) for r in self._q(sql, (*args, int(limit)))]

    # ------------------------------------------------------------ blocklist
    def add_block(self, kind: str, value: str, reason: str = "", ts: float = 0.0):
        if kind not in BLOCK_KINDS:
            raise ValueError(f"block kind must be one of {BLOCK_KINDS}")
        if not value:
            raise ValueError("block value is empty")
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO blocks(kind, value, reason, created_ts) VALUES (?,?,?,?)",
                             (kind, value, reason, ts))
            self._db.commit()

    def remove_block(self, kind: str, value: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM blocks WHERE kind=? AND value=?", (kind, value))
            self._db.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------ audit trail
    def add_audit(self, *, ts, actor, via, action, kind=None, value=None, reason=None):
        with self._lock:
            self._db.execute("INSERT INTO audit(ts, actor, via, action, kind, value, reason) VALUES (?,?,?,?,?,?,?)",
                             (ts, actor, via, action, kind, value, reason))
            self._db.commit()

    def audit(self, limit=200) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM audit ORDER BY ts DESC, id DESC LIMIT ?", (int(limit),))]

    # ------------------------------------------------------------ notifications
    def notify(self, *, ts, severity, kind, title, detail=None, username=None, ip=None, device_id=None,
               dedupe_key=None, window_s=600) -> int:
        """Add a dashboard notification, or bump the count of the same unread one from the last 10 minutes."""
        with self._lock:
            if dedupe_key:
                row = self._db.execute("SELECT id FROM notifications WHERE kind=? AND dedupe_key=? AND read=0 "
                                       "AND last_ts>=? ORDER BY id DESC LIMIT 1", (kind, dedupe_key, ts - window_s)).fetchone()
                if row:
                    self._db.execute("UPDATE notifications SET count=count+1, last_ts=?, detail=? WHERE id=?",
                                     (ts, detail, row["id"]))
                    self._db.commit()
                    return row["id"]
            cur = self._db.execute(
                "INSERT INTO notifications(ts, last_ts, severity, kind, dedupe_key, title, detail, username, ip, device_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)", (ts, ts, severity, kind, dedupe_key, title, detail, username, ip, device_id))
            self._db.commit()
            return cur.lastrowid

    def notifications(self, limit=50) -> dict:
        rows = [dict(r) for r in self._q("SELECT * FROM notifications ORDER BY last_ts DESC, id DESC LIMIT ?", (int(limit),))]
        unread = self._q("SELECT COUNT(*) c, MAX(id) m FROM notifications WHERE read=0", ())[0]
        return {"notifications": rows, "unread": unread["c"], "latest_id": unread["m"] or 0}

    def mark_read(self, ids=None) -> int:
        with self._lock:
            if ids is None:
                cur = self._db.execute("UPDATE notifications SET read=1 WHERE read=0")
            else:
                ids = [int(i) for i in ids][:500]
                cur = self._db.execute(f"UPDATE notifications SET read=1 WHERE id IN ({','.join('?' * len(ids)) or 'NULL'})", ids)
            self._db.commit()
            return cur.rowcount

    # ------------------------------------------------------------ new-device alerts
    def add_device_alert(self, *, ts, username, email, ip, geo, device_id, browser, os) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO device_alerts(ts, username, email, ip, country, city, tz_offset, device_id, browser, os) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (ts, username, email, ip, geo.country, geo.city, geo.tz_offset, device_id, browser, os))
            self._db.commit()
            return cur.lastrowid

    def device_alert(self, alert_id) -> dict | None:
        rows = self._q("SELECT * FROM device_alerts WHERE id=?", (int(alert_id),))
        return dict(rows[0]) if rows else None

    def device_alerts(self, limit=100) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM device_alerts ORDER BY ts DESC, id DESC LIMIT ?", (int(limit),))]

    def answer_device_alert(self, alert_id, status, ts) -> bool:
        """Record the user's answer once; False if it was already answered."""
        with self._lock:
            cur = self._db.execute("UPDATE device_alerts SET status=?, answered_ts=? WHERE id=? AND status='open'",
                                   (status, ts, int(alert_id)))
            self._db.commit()
            return cur.rowcount > 0

    def set_alert_mailed(self, alert_id):
        with self._lock:
            self._db.execute("UPDATE device_alerts SET mailed=1 WHERE id=?", (int(alert_id),))
            self._db.commit()

    # ------------------------------------------------------------ registrations
    def add_registration(self, *, ts, username, email, ip, device_id, browser, os, geo, score, signals,
                         reasons, status, decided_by=None) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO registrations(ts, username, email, ip, device_id, browser, os, country, city, category,"
                " score, signals, reasons, status, decided_by, decided_ts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, username, email, ip, device_id, browser, os, geo.country, geo.city, geo.category, score,
                 json.dumps(signals), json.dumps(reasons), status, decided_by, ts if decided_by else None))
            self._db.commit()
            return cur.lastrowid

    @staticmethod
    def _reg(row) -> dict:
        d = dict(row)
        d["signals"], d["reasons"] = json.loads(d["signals"]), json.loads(d["reasons"])
        return d

    def registration(self, reg_id) -> dict | None:
        rows = self._q("SELECT * FROM registrations WHERE id=?", (int(reg_id),))
        return self._reg(rows[0]) if rows else None

    def registration_for(self, username) -> dict | None:
        """The latest registration of this account, or None."""
        rows = self._q("SELECT * FROM registrations WHERE username=? ORDER BY ts DESC, id DESC LIMIT 1", (username,))
        return self._reg(rows[0]) if rows else None

    def registrations(self, status=None, limit=200) -> list[dict]:
        sql, args = "SELECT * FROM registrations", []
        if status:
            sql += " WHERE status=?"
            args.append(status)
        rows = self._q(sql + " ORDER BY (status='pending') DESC, ts DESC, id DESC LIMIT ?", (*args, int(limit)))
        return [self._reg(r) for r in rows]

    def registrations_from(self, *, ip=None, device_id=None, since, before) -> int:
        col, v = ("ip", ip) if ip else ("device_id", device_id)
        return self._q(f"SELECT COUNT(*) c FROM registrations WHERE {col}=? AND ts>=? AND ts<?",
                       (v, since, before))[0]["c"]

    def decide_registration(self, reg_id, status, actor, ts, note=None) -> bool:
        with self._lock:
            cur = self._db.execute("UPDATE registrations SET status=?, decided_by=?, decided_ts=?, note=? WHERE id=?",
                                   (status, actor, ts, note, int(reg_id)))
            self._db.commit()
            return cur.rowcount > 0

    def pending_registrations(self) -> int:
        return self._q("SELECT COUNT(*) c FROM registrations WHERE status='pending'", ())[0]["c"]

    # ------------------------------------------------------------ data retention
    # ------------------------------------------------------------ failed sign-ins (password step)
    def add_failed_login(self, *, ts, username, ip, geo, error) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO failed_logins(ts, username, ip, country, city, category, error) VALUES (?,?,?,?,?,?,?)",
                (ts, username, ip, geo.country, geo.city, geo.category, error))
            self._db.commit()
            return cur.lastrowid

    def failed_logins(self, *, since=None, search=None, username=None, ip=None, limit=500) -> list[dict]:
        """Newest first; the same filters as decisions() where they apply."""
        where, args = [], []
        if since is not None:
            where.append("ts>=?"); args.append(since)
        for col, v in (("username", username), ("ip", ip)):
            if v:
                where.append(f"{col}=?"); args.append(v)
        if search:
            where.append("(username LIKE ? OR ip LIKE ? OR IFNULL(city,'') LIKE ? OR IFNULL(country,'') LIKE ?)")
            args += [f"%{search}%"] * 4
        sql = "SELECT * FROM failed_logins" + (" WHERE " + " AND ".join(where) if where else "") +               " ORDER BY ts DESC, id DESC LIMIT ?"
        return [dict(r) for r in self._q(sql, (*args, int(limit)))]

    def ip_failed_logins(self, ip, since) -> tuple[int, int]:
        """(failed sign-ins, distinct usernames) from one IP since `since`."""
        r = self._q("SELECT COUNT(*) n, COUNT(DISTINCT username) u FROM failed_logins WHERE ip=? AND ts>=?",
                    (ip, since))[0]
        return r["n"], r["u"]

    def purge_before(self, cutoff: float) -> dict:
        """Delete login history, decisions, notifications and device alerts older than `cutoff`
        (blocks and the audit trail stay)."""
        with self._lock:
            ev = self._db.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            de = self._db.execute("DELETE FROM decisions WHERE ts < ?", (cutoff,)).rowcount
            no = self._db.execute("DELETE FROM notifications WHERE last_ts < ?", (cutoff,)).rowcount
            al = self._db.execute("DELETE FROM device_alerts WHERE ts < ?", (cutoff,)).rowcount
            self._db.execute("DELETE FROM failed_logins WHERE ts < ?", (cutoff,))
            # Decided registrations go; pending ones stay until an administrator decides.
            rg = self._db.execute("DELETE FROM registrations WHERE ts < ? AND status!='pending'", (cutoff,)).rowcount
            self._db.commit()
        return {"events": ev, "decisions": de, "notifications": no, "device_alerts": al, "registrations": rg}

    def blocks(self) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM blocks ORDER BY created_ts DESC", ())]

    def find_block(self, *, username=None, ip=None, device_id=None):
        """First matching block for this login, or None."""
        for kind, v in (("device", device_id), ("ip", ip), ("user", username)):
            if v:
                rows = self._q("SELECT * FROM blocks WHERE kind=? AND value=?", (kind, v))
                if rows:
                    return dict(rows[0])
        return None
