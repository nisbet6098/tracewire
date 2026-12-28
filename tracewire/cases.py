"""Threat Center cases: a confirmed threat, investigated and worked through to an outcome. No Qt code in here.

A case groups one or more confirmed detections and keeps everything about dealing with them:

    Open -> Contained -> Closed (with an outcome: cleaned up, accepted risk, false positive, or inconclusive)

with a summary, a response checklist, evidence (the program's file: hashes, signature, folder), and a timeline of
everything that happened: detections, status changes, ticked checklist items, evidence gathered and your notes. Cases are kept in the Threat Center's own database (threatcenter.db), next to the
detections, so "Delete all history" never removes them.

Tracewire never carries out the checklist itself. Every step is something you do and tick.
"""

import json
import sqlite3
import threading
from datetime import datetime

from .settings import data_folder

OPEN, CONTAINED, CLOSED = "open", "contained", "closed"
STATUS_TEXT = {OPEN: "Open", CONTAINED: "Contained", CLOSED: "Closed"}
OUTCOMES = (
    "True positive: cleaned up",
    "True positive: risk accepted",
    "False positive",
    "Inconclusive",
)
DEFAULT_CHECKLIST = (
    "Identify the program: where it runs from, what started it, whether it is signed (Investigate)",
    "If it is still talking to a bad address, disconnect this computer from the network (Wi-Fi off or cable out)",
    "Check the program's file hash with an online scanner such as VirusTotal",
    "Run a full antivirus scan (a Microsoft Defender Offline scan if you can)",
    "Remove or uninstall the program, or restore from a clean backup",
    "Change passwords used on this computer, from a different clean device, if they could have been exposed",
    "Check other devices on the network for the same detection",
    "Watch for it coming back (the detection reopens if it happens again)",
)
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, status TEXT, severity TEXT, created TEXT, updated TEXT,
    summary TEXT DEFAULT '', outcome TEXT DEFAULT '', closed TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS case_links (
    case_id INTEGER, detection TEXT, added TEXT, PRIMARY KEY (case_id, detection)
);
CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, ts TEXT, kind TEXT, text TEXT
);
CREATE INDEX IF NOT EXISTS case_events_by_case ON case_events (case_id);
CREATE TABLE IF NOT EXISTS case_checklist (
    case_id INTEGER, position INTEGER, item TEXT, done INTEGER DEFAULT 0, done_at TEXT DEFAULT '',
    PRIMARY KEY (case_id, position)
);
CREATE TABLE IF NOT EXISTS case_evidence (
    case_id INTEGER, path TEXT, checked TEXT, data TEXT, PRIMARY KEY (case_id, path)
);
"""
_SEVERITY_RANK = {"High": 0, "Medium": 1, "Low": 2}


def _text(moment):
    return moment.strftime(TIME_FORMAT)


def short_when(text):
    try:
        return datetime.strptime(text, TIME_FORMAT).strftime("%d %b %H:%M")
    except (TypeError, ValueError):
        return text or "-"


class CaseStore:
    def __init__(self, path=None):
        self.path = path or (data_folder() / "threatcenter.db")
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
            self.error = "Cases could not be opened: %s" % problem

    @property
    def working(self):
        return self._conn is not None

    def _run(self, sql, parameters=(), fetch=False, many=False):
        if self._conn is None:
            return [] if fetch else None
        with self._lock:
            try:
                if many:
                    cursor = self._conn.executemany(sql, parameters)
                else:
                    cursor = self._conn.execute(sql, parameters)
                result = cursor.fetchall() if fetch else cursor.lastrowid
                self._conn.commit()
                return result
            except sqlite3.Error as problem:
                self.error = "Cases could not be saved: %s" % problem
                return [] if fetch else None

    def _event(self, case_id, kind, text, now):
        self._run("INSERT INTO case_events (case_id, ts, kind, text) VALUES (?, ?, ?, ?)", (case_id, _text(now), kind, text))
        self._run("UPDATE cases SET updated = ? WHERE id = ?", (_text(now), case_id))

    # ---- making and changing cases ----

    def create(self, title, severity, detection_ids=(), now=None):
        """A new open case with the default checklist. Returns its number."""
        now = now or datetime.now()
        case_id = self._run("INSERT INTO cases (title, status, severity, created, updated) VALUES (?, ?, ?, ?, ?)",
                            (title.strip() or "Untitled case", OPEN, severity, _text(now), _text(now)))
        if case_id is None:
            return None
        self._run("INSERT INTO case_checklist (case_id, position, item) VALUES (?, ?, ?)",
                  [(case_id, position, item) for position, item in enumerate(DEFAULT_CHECKLIST)], many=True)
        self._event(case_id, "status", "Case opened", now)
        for detection_id in detection_ids:
            self.link(case_id, detection_id, now=now)
        return case_id

    def link(self, case_id, detection_id, title="", now=None):
        """Adds a detection to the case (once). Returns True if it was added."""
        now = now or datetime.now()
        existing = self._run("SELECT 1 FROM case_links WHERE case_id = ? AND detection = ?", (case_id, detection_id),
                             fetch=True)
        if existing:
            return False
        self._run("INSERT INTO case_links (case_id, detection, added) VALUES (?, ?, ?)", (case_id, detection_id, _text(now)))
        self._event(case_id, "linked", "Detection added%s" % (": %s" % title if title else ""), now)
        return True

    def set_title(self, case_id, title, now=None):
        title = title.strip()
        if not title:
            return False
        self._run("UPDATE cases SET title = ? WHERE id = ?", (title, case_id))
        self._event(case_id, "edit", "Renamed: %s" % title, now or datetime.now())
        return True

    def set_summary(self, case_id, summary, now=None):
        current = self.get(case_id)
        if current is None or current["summary"] == summary:
            return False
        self._run("UPDATE cases SET summary = ? WHERE id = ?", (summary, case_id))
        self._event(case_id, "edit", "Summary updated", now or datetime.now())
        return True

    def set_severity(self, case_id, severity, now=None):
        self._run("UPDATE cases SET severity = ? WHERE id = ?", (severity, case_id))
        self._event(case_id, "edit", "Severity set to %s" % severity, now or datetime.now())

    def set_status(self, case_id, status, outcome="", now=None):
        if status not in STATUS_TEXT:
            return False
        now = now or datetime.now()
        if status == CLOSED:
            self._run("UPDATE cases SET status = ?, outcome = ?, closed = ? WHERE id = ?",
                      (status, outcome, _text(now), case_id))
            self._event(case_id, "status", "Case closed%s" % (": %s" % outcome if outcome else ""), now)
        else:
            self._run("UPDATE cases SET status = ?, outcome = '', closed = '' WHERE id = ?", (status, case_id))
            self._event(case_id, "status", "Marked %s" % STATUS_TEXT[status], now)
        return True

    def add_note(self, case_id, text, now=None):
        text = text.strip()
        if not text:
            return False
        self._event(case_id, "note", text, now or datetime.now())
        return True

    def set_check(self, case_id, position, done, now=None):
        now = now or datetime.now()
        rows = self._run("SELECT item, done FROM case_checklist WHERE case_id = ? AND position = ?", (case_id, position),
                         fetch=True)
        if not rows or bool(rows[0][1]) == bool(done):
            return False
        self._run("UPDATE case_checklist SET done = ?, done_at = ? WHERE case_id = ? AND position = ?",
                  (1 if done else 0, _text(now) if done else "", case_id, position))
        self._event(case_id, "checklist", "%s: %s" % ("Done" if done else "Not done", rows[0][0]), now)
        return True

    def add_check(self, case_id, item, now=None):
        item = item.strip()
        if not item:
            return False
        rows = self._run("SELECT COALESCE(MAX(position), -1) FROM case_checklist WHERE case_id = ?", (case_id,), fetch=True)
        position = (rows[0][0] if rows else -1) + 1
        self._run("INSERT INTO case_checklist (case_id, position, item) VALUES (?, ?, ?)", (case_id, position, item))
        self._event(case_id, "checklist", "Step added: %s" % item, now or datetime.now())
        return True

    def add_evidence(self, case_id, result, now=None):
        """Keeps one examined file (evidence.examine_file) with the case; examining it again replaces it.
        The timeline gets a one-line summary."""
        now = now or datetime.now()
        path = result.get("path") or ""
        if not path:
            return False
        self._run("INSERT OR REPLACE INTO case_evidence (case_id, path, checked, data) VALUES (?, ?, ?, ?)",
                  (case_id, path, _text(now), json.dumps(result)))
        self._event(case_id, "evidence", evidence_summary(result), now)
        return True

    def evidence(self, case_id):
        """The files examined for a case, newest first: [result dict]."""
        found = []
        for _path, checked, data in self._run("SELECT path, checked, data FROM case_evidence WHERE case_id = ? "
                                              "ORDER BY checked DESC", (case_id,), fetch=True):
            try:
                result = json.loads(data)
            except (TypeError, ValueError):
                continue
            result["saved"] = checked
            found.append(result)
        return found

    def evidence_with(self, file_hash):
        """[(case number, file path)] for examined files with this SHA-256 or MD5 hash (for Intel lookup)."""
        file_hash = (file_hash or "").lower()
        if len(file_hash) not in (32, 64):
            return []
        found = []
        for case_id, path, data in self._run("SELECT case_id, path, data FROM case_evidence WHERE data LIKE ?",
                                              ("%" + file_hash + "%",), fetch=True):
            try:
                result = json.loads(data)
            except (TypeError, ValueError):
                continue
            if file_hash in (result.get("sha256"), result.get("md5")):
                found.append((case_id, path))
        return found

    # ---- reading ----

    def get(self, case_id):
        rows = self._run("SELECT id, title, status, severity, created, updated, summary, outcome, closed FROM cases "
                         "WHERE id = ?", (case_id,), fetch=True)
        if not rows:
            return None
        names = ("id", "title", "status", "severity", "created", "updated", "summary", "outcome", "closed")
        case = dict(zip(names, rows[0]))
        case["detections"] = [r[0] for r in self._run(
            "SELECT detection FROM case_links WHERE case_id = ? ORDER BY added", (case_id,), fetch=True)]
        case["checklist"] = [{"position": r[0], "item": r[1], "done": bool(r[2]), "done_at": r[3]} for r in self._run(
            "SELECT position, item, done, done_at FROM case_checklist WHERE case_id = ? ORDER BY position", (case_id,),
            fetch=True)]
        return case

    def events(self, case_id):
        """[(time text, kind, text)], oldest first."""
        return self._run("SELECT ts, kind, text FROM case_events WHERE case_id = ? ORDER BY ts, id", (case_id,),
                         fetch=True)

    def case_for(self, detection_id):
        """The open (or newest) case a detection belongs to, or None."""
        rows = self._run("SELECT c.id FROM cases c JOIN case_links l ON l.case_id = c.id WHERE l.detection = ? "
                         "ORDER BY (c.status = 'closed'), c.id DESC LIMIT 1", (detection_id,), fetch=True)
        return rows[0][0] if rows else None

    def open_cases(self):
        """[(id, title)] of cases that are not closed, newest first."""
        return [(r[0], r[1]) for r in self._run("SELECT id, title FROM cases WHERE status != ? ORDER BY id DESC",
                                                 (CLOSED,), fetch=True)]

    def counts(self):
        counts = {status: 0 for status in STATUS_TEXT}
        for status, number in self._run("SELECT status, COUNT(*) FROM cases GROUP BY status", fetch=True):
            counts[status] = number
        return counts

    def rows(self, statuses=None):
        """Table rows (RowTableModel format)."""
        found = self._run(
            "SELECT c.id, c.title, c.status, c.severity, c.updated, c.outcome, "
            "(SELECT COUNT(*) FROM case_links l WHERE l.case_id = c.id), "
            "(SELECT COUNT(*) FROM case_checklist k WHERE k.case_id = c.id AND k.done = 1), "
            "(SELECT COUNT(*) FROM case_checklist k WHERE k.case_id = c.id) FROM cases c", fetch=True)
        rows = []
        for case_id, title, status, severity, updated, outcome, linked, done, steps in found:
            if statuses is not None and status not in statuses:
                continue
            cells = ["#%d" % case_id, STATUS_TEXT.get(status, status), severity, title, str(linked),
                     "%d/%d" % (done, steps), short_when(updated)]
            rows.append({"key": case_id, "cells": cells, "status": status,
                         "sort": [case_id, {OPEN: 0, CONTAINED: 1, CLOSED: 2}.get(status, 3),
                                  _SEVERITY_RANK.get(severity, 9), title.lower(), linked, done, updated],
                         "search": " ".join(cells + [outcome or ""]).lower()})
        return rows


def evidence_summary(result):
    """One line for the timeline about an examined file."""
    name = str(result.get("path") or "").replace("/", "\\").split("\\")[-1] or "file"
    parts = []
    signature = (result.get("signature") or {}).get("status")
    if signature == "Valid":
        parts.append("signed by %s" % ((result.get("signature") or {}).get("signer") or "?"))
    elif signature == "NotSigned":
        parts.append("NOT signed")
    elif signature and signature != "Unknown":
        parts.append("signature %s" % signature)
    if result.get("sha256"):
        parts.append("SHA-256 %s..." % result["sha256"][:16])
    if result.get("hash_matches"):
        parts.append("HASH IS ON A THREAT LIST")
    if result.get("folder_warning"):
        parts.append("runs from %s" % result["folder_warning"])
    if result.get("error"):
        parts.append(result["error"])
    return "Examined %s: %s" % (name, ", ".join(parts) if parts else "no details")


def timeline(case_store, detection_store, case_id, extra=()):
    """Everything that happened in a case, oldest first: [(time text, source, text)].
    Merges the case's own events with the events of every detection linked to it, and any extra entries (the
    programs' past connections from History, see evidence.history_entries)."""
    case = case_store.get(case_id)
    if case is None:
        return []
    entries = [(ts, "Case", text) for ts, _kind, text in case_store.events(case_id)]
    for detection_id in case["detections"]:
        item = detection_store.items.get(detection_id)
        label = item["title"] if item else "Detection"
        for ts, what in detection_store.events(detection_id, 200):
            entries.append((ts, label, what))
    entries.extend(extra)
    entries.sort(key=lambda entry: entry[0])
    return entries
