"""Tracewire's memory: a small database on this computer of what your computer has talked to, the alerts
that were raised, and the devices that joined your network. No Qt code in here.

It records which program connected to which address, on which port, and when. It never records what was
sent or received. Everything stays in one file in Tracewire's data folder, and old records are deleted
after the number of days you choose in Settings."""

import json
import sqlite3
import threading
from datetime import datetime, timedelta

from .alerts import _is_loopback
from .protocols import _is_live
from .settings import Settings, data_folder

RETENTION_CHOICES = (7, 30, 90, 365)   # days
DEFAULT_RETENTION = 30
FLUSH_SECONDS = 60       # connection records are written in a batch this often
ALERT_REFRESH_SECONDS = 60   # an alert that is still happening has its "last seen" time saved this often
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"
CHECK_SECONDS = 3        # how often Tracewire looks at your connections (see alert_monitor.py)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    key TEXT PRIMARY KEY, severity TEXT, title TEXT, program TEXT, detail TEXT, advice TEXT,
    first_seen TEXT, last_seen TEXT, active INTEGER, times INTEGER DEFAULT 1
);
CREATE TABLE IF NOT EXISTS contacts (
    day TEXT, program TEXT, protocol TEXT, address TEXT, port INTEGER,
    first_seen TEXT, last_seen TEXT, samples INTEGER,
    PRIMARY KEY (day, program, protocol, address, port)
);
CREATE INDEX IF NOT EXISTS contacts_last_seen ON contacts (last_seen);
CREATE TABLE IF NOT EXISTS device_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, event TEXT, key TEXT, name TEXT, ip TEXT, mac TEXT
);
CREATE TABLE IF NOT EXISTS latency (
    minute INTEGER, address TEXT, count INTEGER, replies INTEGER,
    average REAL, median REAL, best REAL, worst REAL, jitter REAL,
    PRIMARY KEY (minute, address)
);
"""


def to_text(moment):
    return moment.strftime(TIME_FORMAT)


def from_text(text):
    try:
        return datetime.strptime(text, TIME_FORMAT)
    except (TypeError, ValueError):
        return datetime.now()


def when_text(text, now):
    """'14:02:11' for today, '20 Nov 14:02' for another day."""
    moment = from_text(text)
    if moment.date() == now.date():
        return moment.strftime("%H:%M:%S")
    return moment.strftime("%d %b %H:%M")


def duration_text(seconds):
    """'under a minute', '4 min', '2 h 5 min'."""
    seconds = int(seconds)
    if seconds < 60:
        return "under a minute"
    minutes = seconds // 60
    if minutes < 60:
        return "%d min" % minutes
    return "%d h %d min" % (minutes // 60, minutes % 60)


def range_start(range_key, today=None):
    """The first day (as text) to show for 'today', '7', '30' or 'all'. '' means no limit."""
    today = today or datetime.now().date()
    if range_key == "all":
        return ""
    days = 1 if range_key == "today" else int(range_key)
    return (today - timedelta(days=days - 1)).isoformat()


class HistoryDB:
    CONTACTS_LIMIT = 500   # most records contacts_for() returns for one program
    LATENCY_MAX_DAYS = 30  # latency is kept at most this long (one row per target per minute), even if History is longer

    def __init__(self, path=None, settings=None):
        self.path = path or (data_folder() / "history.db")
        self.settings = settings or Settings()
        self.error = ""
        self._lock = threading.Lock()
        self._conn = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
        except (OSError, sqlite3.Error) as problem:
            self._conn = None
            self.error = "History is off because its database could not be opened: %s" % problem

    @property
    def working(self):
        return self._conn is not None

    # ---- running a statement safely ----

    def _run(self, sql, parameters=(), many=False, fetch=False):
        if self._conn is None:
            return []
        with self._lock:
            try:
                cursor = self._conn.executemany(sql, parameters) if many else self._conn.execute(sql, parameters)
                rows = cursor.fetchall() if fetch else []
                self._conn.commit()
                return rows
            except sqlite3.Error as problem:
                self.error = "History could not be saved: %s" % problem
                return []

    # ---- retention ----

    @property
    def retention_days(self):
        try:
            days = int(self.settings.get("history_days", DEFAULT_RETENTION))
        except (TypeError, ValueError):
            days = DEFAULT_RETENTION
        return days if days in RETENTION_CHOICES else DEFAULT_RETENTION

    def set_retention_days(self, days):
        return self.settings.set("history_days", days)

    def prune(self, now=None):
        """Deletes records older than the retention time. Alerts that are still active are kept."""
        cutoff = to_text((now or datetime.now()) - timedelta(days=self.retention_days))
        self._run("DELETE FROM contacts WHERE last_seen < ?", (cutoff,))
        self._run("DELETE FROM alerts WHERE last_seen < ? AND active = 0", (cutoff,))
        self._run("DELETE FROM device_events WHERE ts < ?", (cutoff,))
        latency_days = min(self.retention_days, self.LATENCY_MAX_DAYS)
        latency_cutoff = int(((now or datetime.now()) - timedelta(days=latency_days)).timestamp() // 60)
        self._run("DELETE FROM latency WHERE minute < ?", (latency_cutoff,))

    def clear(self):
        """Deletes everything."""
        for table in ("contacts", "alerts", "device_events", "latency"):
            self._run("DELETE FROM %s" % table)
        if self._conn is not None:
            with self._lock:
                try:
                    self._conn.execute("VACUUM")
                except sqlite3.Error:
                    pass

    def counts(self):
        return {name: (self._run("SELECT COUNT(*) FROM %s" % table, fetch=True) or [(0,)])[0][0]
                for name, table in (("contacts", "contacts"), ("alerts", "alerts"), ("devices", "device_events"),
                                    ("latency", "latency"))}

    def size_bytes(self):
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += self.path.with_name(self.path.name + suffix).stat().st_size
            except OSError:
                pass
        return total

    def close(self):
        if self._conn is not None:
            with self._lock:
                self._conn.close()
            self._conn = None

    # ---- alerts ----

    @staticmethod
    def key_text(key):
        return json.dumps(list(key), default=str)

    def save_alert(self, alert, times=1):
        self._run(
            "INSERT INTO alerts (key, severity, title, program, detail, advice, first_seen, last_seen, active, times) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET severity=excluded.severity, "
            "title=excluded.title, program=excluded.program, detail=excluded.detail, advice=excluded.advice, "
            "last_seen=excluded.last_seen, active=excluded.active, times=excluded.times",
            (self.key_text(alert["key"]), alert["severity"], alert["title"], alert["program"], alert["detail"],
             alert["advice"], to_text(alert["first_seen"]), to_text(alert["last_seen"]),
             1 if alert["active"] else 0, times))

    def load_alerts(self, limit=300):
        """Saved alerts as the alert engine's own dicts, all marked as not active."""
        rows = self._run("SELECT key, severity, title, program, detail, advice, first_seen, last_seen, times "
                         "FROM alerts ORDER BY last_seen DESC LIMIT ?", (limit,), fetch=True)
        alerts = []
        for key, severity, title, program, detail, advice, first_seen, last_seen, times in rows:
            try:
                key = tuple(json.loads(key))
            except ValueError:
                continue
            alerts.append({"key": key, "severity": severity, "title": title, "program": program, "detail": detail,
                           "advice": advice, "first_seen": from_text(first_seen), "last_seen": from_text(last_seen),
                           "active": False, "missed": 0, "times": times})
        return alerts

    # ---- connections ----

    def add_contacts(self, batch):
        """batch: (day, program, protocol, address, port, first_seen, last_seen, samples) tuples."""
        self._run(
            "INSERT INTO contacts (day, program, protocol, address, port, first_seen, last_seen, samples) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(day, program, protocol, address, port) DO UPDATE SET "
            "last_seen=excluded.last_seen, samples=samples + excluded.samples",
            list(batch), many=True)

    # ---- latency ----

    def add_latency(self, minute, summaries):
        """minute: whole minutes since 1970 (time // 60). summaries: {address: summary dict from latency.summarise}."""
        batch = [(minute, address, s["count"], s["replies"], s["average"], s["median"], s["best"], s["worst"],
                  s["jitter"]) for address, s in summaries.items() if s["count"]]
        if batch:
            self._run("INSERT OR REPLACE INTO latency (minute, address, count, replies, average, median, best, worst, "
                      "jitter) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", batch, many=True)

    def latency_since(self, minute, addresses=None):
        """Saved minutes from `minute` on, oldest first: [{"minute", "address", "count", "replies", "average",
        "median", "best", "worst", "jitter"}]. addresses limits it to those targets."""
        rows = self._run("SELECT minute, address, count, replies, average, median, best, worst, jitter FROM latency "
                         "WHERE minute >= ? ORDER BY minute", (minute,), fetch=True)
        names = ("minute", "address", "count", "replies", "average", "median", "best", "worst", "jitter")
        wanted = set(addresses) if addresses is not None else None
        return [dict(zip(names, row)) for row in rows if wanted is None or row[1] in wanted]

    def contacts_since(self, day_text="", limit=5000):
        """Connection records from `day_text` on (all of them if it is empty), newest first."""
        sql = ("SELECT program, protocol, address, port, MIN(first_seen), MAX(last_seen), SUM(samples) FROM contacts "
               "%s GROUP BY program, protocol, address, port ORDER BY MAX(last_seen) DESC LIMIT ?")
        if day_text:
            rows = self._run(sql % "WHERE day >= ?", (day_text, limit), fetch=True)
        else:
            rows = self._run(sql % "", (limit,), fetch=True)
        return [{"program": r[0], "protocol": r[1], "address": r[2], "port": r[3],
                 "first_seen": r[4], "last_seen": r[5], "samples": r[6]} for r in rows]

    def contacts_for(self, program, limit=None):
        """Every address one program has connected to (for the Investigate window), newest first."""
        rows = self._run(
            "SELECT protocol, address, port, MIN(first_seen), MAX(last_seen), SUM(samples) FROM contacts "
            "WHERE program = ? GROUP BY protocol, address, port ORDER BY MAX(last_seen) DESC LIMIT ?",
            (program, limit or self.CONTACTS_LIMIT), fetch=True)
        return [{"protocol": r[0], "address": r[1], "port": r[2], "first_seen": r[3], "last_seen": r[4],
                 "samples": r[5]} for r in rows]

    def contacts_with(self, address, limit=200):
        """Every program that has connected to one address (for Intel lookup), newest first."""
        rows = self._run(
            "SELECT program, protocol, port, MIN(first_seen), MAX(last_seen), SUM(samples) FROM contacts "
            "WHERE address = ? GROUP BY program, protocol, port ORDER BY MAX(last_seen) DESC LIMIT ?",
            (address, limit), fetch=True)
        return [{"program": r[0], "protocol": r[1], "port": r[2], "first_seen": r[3], "last_seen": r[4],
                 "samples": r[5]} for r in rows]

    # ---- devices ----

    def add_device_event(self, event, device, now=None):
        self._run("INSERT INTO device_events (ts, event, key, name, ip, mac) VALUES (?, ?, ?, ?, ?, ?)",
                  (to_text(now or datetime.now()), event, device.get("key", ""), device.get("name", ""),
                   device.get("ip", ""), device.get("mac", "")))

    def recent_device_events(self, limit=100):
        rows = self._run("SELECT ts, event, name, ip, mac FROM device_events ORDER BY id DESC LIMIT ?",
                         (limit,), fetch=True)
        return [{"ts": r[0], "event": r[1], "name": r[2], "ip": r[3], "mac": r[4]} for r in rows]


class HistoryRecorder:
    """Watches the connection list and the alert list as they are refreshed and writes what is new."""

    def __init__(self, db):
        self.db = db
        self._contacts = {}        # (day, program, protocol, address, port) -> [first seen, last seen, samples]
        self._alerts = {}          # alert key text -> [was active, time last saved, times raised]
        self._last_flush = None    # time of the last write of connection records

    def load_alerts(self):
        """Alerts saved in earlier sessions. Call once, before observe()."""
        alerts = self.db.load_alerts()
        now = datetime.now()
        for alert in alerts:
            self._alerts[self.db.key_text(alert["key"])] = [False, now, alert.get("times", 1)]
        return alerts

    def observe(self, rows, alerts, now=None):
        """rows: the connection rows. alerts: the alert engine's {key: alert} dict."""
        now = now or datetime.now()
        if self._last_flush is None:
            self._last_flush = now

        day = now.date().isoformat()
        for row in rows:
            if row["listening"] or not _is_live(row):
                continue
            if row["cells"][7] not in ("Internet", "Local network") or _is_loopback(row["key"][3]):
                continue
            protocol, _local, _lport, address, port, _pid = row["key"]
            key = (day, row["cells"][0], protocol, address, port)
            entry = self._contacts.get(key)
            if entry is None:
                self._contacts[key] = [now, now, 1]
            else:
                entry[1] = now
                entry[2] += 1

        for key, alert in alerts.items():
            text = self.db.key_text(key)
            state = self._alerts.get(text)
            if state is None:
                self._alerts[text] = [alert["active"], now, 1]
                self.db.save_alert(alert, 1)
            elif alert["active"] != state[0]:
                if alert["active"]:
                    state[2] += 1   # it has come back
                state[0], state[1] = alert["active"], now
                self.db.save_alert(alert, state[2])
            elif alert["active"] and (now - state[1]).total_seconds() >= ALERT_REFRESH_SECONDS:
                state[1] = now
                self.db.save_alert(alert, state[2])

        if (now - self._last_flush).total_seconds() >= FLUSH_SECONDS:
            self.flush(now)

    def flush(self, now=None):
        """Write the connection records waiting in memory. Called every minute, and when Tracewire closes."""
        self._last_flush = now or datetime.now()
        if not self._contacts:
            return
        batch = [(day, program, protocol, address, port, to_text(first), to_text(last), samples)
                 for (day, program, protocol, address, port), (first, last, samples) in self._contacts.items()]
        self._contacts = {}
        self.db.add_contacts(batch)

    def clear_all(self):
        """Delete all history, including what is waiting in memory."""
        self._contacts = {}
        self._alerts = {}
        self.db.clear()
