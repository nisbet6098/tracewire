"""The Threat Center's detections: every security alert becomes a detection you can triage. No Qt code in here.

A detection is one security alert (threat-feed match, exposed sharing port, new listener, incoming connection,
unencrypted traffic, suspicious port, burst of hosts) with your verdict on it:

    New -> Investigating -> Confirmed      (a real threat; it becomes a case in a later step)
                         -> False positive (with a reason: dismissed once, or never flagged again)
                         -> Resolved       (dealt with)

A dismissed or resolved detection that happens again is reopened as New, so nothing slips by. Something that is
already happening when Tracewire starts counts as carrying on, not as happening again (restarting Tracewire does
not reopen anything); a condition that never stops, such as a sharing port you use on purpose, is best marked as a
false positive with "never flag again". "Never flag again"
is done by the caller through the alert rules' ignore list, so it also stops the alert and its pop-ups, and can be
undone in Settings.

Detections, your notes and every status change are kept in their own database (threatcenter.db), separate from
History, so "Delete all history" never removes evidence you have been working on.
"""

import json
import sqlite3
import threading
from datetime import datetime

from .settings import data_folder

SECURITY_KINDS = ("threat", "pastthreat", "badlookup", "exposed", "newlisten", "incoming", "cleartext", "suspect",
                  "burst")

NEW, INVESTIGATING, CONFIRMED, FALSE_POSITIVE, RESOLVED = "new", "investigating", "confirmed", "false_positive", "resolved"
STATUS_TEXT = {NEW: "New", INVESTIGATING: "Investigating", CONFIRMED: "Confirmed", FALSE_POSITIVE: "False positive",
               RESOLVED: "Resolved"}
OPEN_STATUSES = (NEW, INVESTIGATING, CONFIRMED)
REOPENS = (FALSE_POSITIVE, RESOLVED)   # these come back as New if the same thing happens again
TOUCH_SECONDS = 60                     # how often "last seen" is written while a detection stays active
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS detections (
    id TEXT PRIMARY KEY, kind TEXT, severity TEXT, title TEXT, program TEXT, detail TEXT, advice TEXT,
    first_seen TEXT, last_seen TEXT, times INTEGER, status TEXT, status_changed TEXT, reason TEXT,
    notes TEXT DEFAULT '', active INTEGER
);
CREATE TABLE IF NOT EXISTS detection_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, detection TEXT, ts TEXT, what TEXT
);
CREATE INDEX IF NOT EXISTS detection_events_by_detection ON detection_events (detection);
"""
_COLUMNS = ("id", "kind", "severity", "title", "program", "detail", "advice", "first_seen", "last_seen", "times",
            "status", "status_changed", "reason", "notes", "active")


def key_text(key):
    return json.dumps(list(key), default=str)


def key_from_text(text):
    try:
        return tuple(json.loads(text))
    except ValueError:
        return ()


def is_security(alert):
    key = alert.get("key")
    return bool(key) and key[0] in SECURITY_KINDS


def _text(moment):
    return moment.strftime(TIME_FORMAT)


def short_when(text):
    """'2026-11-25 20:15:14' -> '25 Nov 20:15' for the table (day first, as in the UK)."""
    try:
        return datetime.strptime(text, TIME_FORMAT).strftime("%d %b %H:%M")
    except (TypeError, ValueError):
        return text or "-"


class DetectionStore:
    def __init__(self, path=None):
        self.path = path or (data_folder() / "threatcenter.db")
        self.error = ""
        self._lock = threading.Lock()
        self._conn = None
        self.items = {}          # id -> detection dict
        self._touched = {}       # id -> when last_seen was last written
        self._started = False    # the first observe after start-up only picks up what is already happening
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
            for row in self._conn.execute("SELECT %s FROM detections" % ", ".join(_COLUMNS)):
                item = dict(zip(_COLUMNS, row))
                item["active"] = False  # nothing is live until the alert engine says so this session
                self.items[item["id"]] = item
        except (OSError, sqlite3.Error) as problem:
            self._conn = None
            self.error = "The Threat Center could not open its database: %s" % problem

    @property
    def working(self):
        return self._conn is not None

    def _run(self, sql, parameters=()):
        if self._conn is None:
            return
        with self._lock:
            try:
                self._conn.execute(sql, parameters)
                self._conn.commit()
            except sqlite3.Error as problem:
                self.error = "The Threat Center could not save: %s" % problem

    def _save(self, item):
        self._run("INSERT OR REPLACE INTO detections (%s) VALUES (%s)" % (", ".join(_COLUMNS), ", ".join("?" * len(_COLUMNS))),
                  tuple(int(item[c]) if c == "active" else item[c] for c in _COLUMNS))

    def _event(self, detection_id, what, now):
        self._run("INSERT INTO detection_events (detection, ts, what) VALUES (?, ?, ?)", (detection_id, _text(now), what))

    # ---- following the alert engine ----

    def observe(self, alerts, now=None):
        """alerts: the alert engine's {key: alert}. Returns the ids of detections that are new or reopened."""
        now = now or datetime.now()
        fresh = []
        live = set()
        starting, self._started = not self._started, True
        for key, alert in alerts.items():
            if not is_security(alert) or not alert.get("active"):
                continue
            detection_id = key_text(key)
            live.add(detection_id)
            item = self.items.get(detection_id)
            if item is None:
                item = {"id": detection_id, "kind": key[0], "severity": alert["severity"], "title": alert["title"],
                        "program": alert.get("program", ""), "detail": alert.get("detail", ""),
                        "advice": alert.get("advice", ""), "first_seen": _text(now), "last_seen": _text(now),
                        "times": 1, "status": NEW, "status_changed": _text(now), "reason": "", "notes": "",
                        "active": True}
                self.items[detection_id] = item
                self._save(item)
                self._event(detection_id, "Detected: %s" % alert.get("detail", alert["title"]), now)
                self._touched[detection_id] = now
                fresh.append(detection_id)
                continue
            changed = False
            if not item["active"] and starting:
                item["active"] = True   # it was already happening before Tracewire started: carrying on
                changed = True
            elif not item["active"]:
                item["active"] = True
                item["times"] += 1
                changed = True
                if item["status"] in REOPENS:
                    item["status"], item["status_changed"], item["reason"] = NEW, _text(now), ""
                    self._event(detection_id, "Happened again, so reopened as New", now)
                    fresh.append(detection_id)
                else:
                    self._event(detection_id, "Happened again", now)
            for field in ("severity", "title", "detail", "advice"):
                value = alert.get(field, item[field])
                if value != item[field]:
                    item[field] = value
                    changed = True
            item["last_seen"] = _text(now)
            last_write = self._touched.get(detection_id)
            if changed or last_write is None or (now - last_write).total_seconds() >= TOUCH_SECONDS:
                self._save(item)
                self._touched[detection_id] = now
        for detection_id, item in self.items.items():
            if item["active"] and detection_id not in live:
                item["active"] = False
                self._save(item)
        return fresh

    def add_finding(self, alert, now=None):
        """A detection found outside the live alert list (such as a past connection in History). Returns True if it
        is new; one that is already known is left alone, whatever its status."""
        detection_id = key_text(alert["key"])
        if detection_id in self.items:
            return False
        now = now or datetime.now()
        item = {"id": detection_id, "kind": alert["key"][0], "severity": alert["severity"], "title": alert["title"],
                "program": alert.get("program", ""), "detail": alert.get("detail", ""),
                "advice": alert.get("advice", ""), "first_seen": _text(now), "last_seen": _text(now), "times": 1,
                "status": NEW, "status_changed": _text(now), "reason": "", "notes": "", "active": False}
        self.items[detection_id] = item
        self._save(item)
        self._event(detection_id, "Found: %s" % item["detail"], now)
        return True

    # ---- your triage ----

    def set_status(self, detection_id, status, reason="", now=None):
        item = self.items.get(detection_id)
        if item is None or status not in STATUS_TEXT:
            return False
        now = now or datetime.now()
        item["status"], item["status_changed"], item["reason"] = status, _text(now), reason.strip()
        self._save(item)
        what = "Marked %s" % STATUS_TEXT[status]
        if reason.strip():
            what += ": %s" % reason.strip()
        self._event(detection_id, what, now)
        return True

    def set_notes(self, detection_id, notes, now=None):
        item = self.items.get(detection_id)
        if item is None:
            return False
        if notes == item["notes"]:
            return True
        item["notes"] = notes
        self._save(item)
        self._event(detection_id, "Notes updated", now or datetime.now())
        return True

    def events(self, detection_id, limit=50):
        """[(time text, what)], newest first."""
        if self._conn is None:
            return []
        with self._lock:
            try:
                return self._conn.execute("SELECT ts, what FROM detection_events WHERE detection = ? ORDER BY id DESC "
                                          "LIMIT ?", (detection_id, limit)).fetchall()
            except sqlite3.Error:
                return []

    def counts(self):
        counts = {status: 0 for status in STATUS_TEXT}
        for item in self.items.values():
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        return counts

    def rows(self, statuses=None):
        """Table rows (RowTableModel format), newest activity first in the default sort."""
        severity_rank = {"High": 0, "Medium": 1, "Low": 2}
        status_rank = {NEW: 0, INVESTIGATING: 1, CONFIRMED: 2, FALSE_POSITIVE: 3, RESOLVED: 4}
        rows = []
        for item in self.items.values():
            if statuses is not None and item["status"] not in statuses:
                continue
            cells = [STATUS_TEXT[item["status"]], item["severity"], item["title"], item["program"] or "-",
                     str(item["times"]), short_when(item["first_seen"]), short_when(item["last_seen"]),
                     "Yes" if item["active"] else ""]
            rows.append({
                "key": item["id"], "cells": cells, "status": item["status"],
                "sort": [status_rank.get(item["status"], 9), severity_rank.get(item["severity"], 9),
                         item["title"].lower(), (item["program"] or "").lower(), item["times"], item["first_seen"],
                         item["last_seen"], 0 if item["active"] else 1],
                "search": " ".join(cells + [item["detail"], item["notes"]]).lower(),
            })
        return rows

    def alert_for(self, detection_id):
        """An alert-shaped dict for the Investigate window, from the saved detection."""
        item = self.items.get(detection_id)
        if item is None:
            return None
        return {"key": key_from_text(detection_id), "severity": item["severity"], "title": item["title"],
                "program": item["program"], "detail": item["detail"], "advice": item["advice"],
                "first_seen": datetime.strptime(item["first_seen"], TIME_FORMAT),
                "last_seen": datetime.strptime(item["last_seen"], TIME_FORMAT), "active": item["active"]}
