"""Records how much data this computer sends and receives, and answers questions about it.
No Qt code in here.

Every few seconds the recorder reads each network adapter's running byte counters and works out how much
was used since the last reading. The amounts are added up in 5-minute slots and saved in a small
database file (usage.db) in your user data folder, so the history survives restarts.

Tracewire can only record while it is running."""

import math
import os
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path

from .formatting import format_bytes
from .interfaces import classify_interface
from .speedtest import history_path

BUCKET_SECONDS = 300      # data is saved in 5-minute slots
RETENTION_DAYS = 400      # older data is deleted
# Adapters whose data counts towards the totals. VPN tunnels and virtual adapters are left out, because
# their data also passes through a real adapter and would be counted twice.
COUNTED_KINDS = ("Wi-Fi", "Ethernet", "Bluetooth", "Other")
RANGES = [("24h", "24 hours"), ("7d", "7 days"), ("30d", "30 days")]


def database_path():
    return history_path().parent / "usage.db"


def is_counted(name):
    return classify_interface(name) in COUNTED_KINDS


# ---- Recording ----

class UsageRecorder:
    """Turns repeated readings of the byte counters into amounts used. Holds them until they are saved."""

    def __init__(self):
        self._last = {}     # adapter -> (bytes received, bytes sent) at the last reading
        self.pending = {}   # (slot start, adapter) -> [downloaded, uploaded]

    def sample(self, counters, now):
        """counters: {adapter name: (bytes received, bytes sent)}. now: seconds since 1970."""
        slot = int(now // BUCKET_SECONDS * BUCKET_SECONDS)
        for name, (received, sent) in counters.items():
            if classify_interface(name) == "Loopback":
                continue  # traffic inside this computer never leaves it
            previous = self._last.get(name)
            self._last[name] = (received, sent)
            if previous is None:
                continue  # the first reading only sets the starting point
            # A counter that went down was reset (adapter restarted), so everything now on it is new.
            down = received - previous[0] if received >= previous[0] else received
            up = sent - previous[1] if sent >= previous[1] else sent
            if down or up:
                amounts = self.pending.setdefault((slot, name), [0, 0])
                amounts[0] += down
                amounts[1] += up
        for name in [n for n in self._last if n not in counters]:
            del self._last[name]  # adapter disappeared; it gets a fresh starting point if it comes back

    def drain(self):
        """Hand over everything waiting to be saved, as (slot, adapter, downloaded, uploaded) tuples."""
        rows = [(slot, name, down, up) for (slot, name), (down, up) in self.pending.items()]
        self.pending = {}
        return rows

    def restore(self, rows):
        """Put rows back after a failed save, so nothing is lost."""
        for slot, name, down, up in rows:
            amounts = self.pending.setdefault((slot, name), [0, 0])
            amounts[0] += down
            amounts[1] += up


class UsageStore:
    """The database file. Raises sqlite3.Error if the disk or file misbehaves."""

    def __init__(self, path=None):
        self.path = Path(path or database_path())
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._db = self._open()
        except sqlite3.DatabaseError:
            # The file is damaged. Keep it to one side and start a fresh one rather than failing.
            os.replace(self.path, self.path.with_name("usage.db.damaged-%d" % int(time.time())))
            self._db = self._open()

    def _open(self):
        db = sqlite3.connect(self.path)
        try:
            db.execute(
                "CREATE TABLE IF NOT EXISTS usage ("
                "bucket INTEGER NOT NULL, interface TEXT NOT NULL, down INTEGER NOT NULL, up INTEGER NOT NULL, "
                "PRIMARY KEY (bucket, interface))"
            )
            db.commit()
        except sqlite3.DatabaseError:
            db.close()
            raise
        return db

    def add_many(self, rows):
        with self._db:
            self._db.executemany(
                "INSERT INTO usage (bucket, interface, down, up) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(bucket, interface) DO UPDATE SET down = down + excluded.down, up = up + excluded.up",
                rows,
            )

    def rows_since(self, start):
        """(slot start, adapter, downloaded, uploaded) for every slot from the Unix time `start` on."""
        return self._db.execute(
            "SELECT bucket, interface, down, up FROM usage WHERE bucket >= ? ORDER BY bucket", (int(start),)
        ).fetchall()

    def first_slot(self):
        """Unix time of the oldest saved slot, or None if nothing is saved."""
        return self._db.execute("SELECT MIN(bucket) FROM usage").fetchone()[0]

    def prune(self, now=None):
        cutoff = int((now or time.time()) - RETENTION_DAYS * 86400)
        with self._db:
            self._db.execute("DELETE FROM usage WHERE bucket < ?", (cutoff,))

    def clear(self):
        with self._db:
            self._db.execute("DELETE FROM usage")

    def close(self):
        self._db.close()


# ---- Reports ----

def range_start(range_key, now):
    """The first moment shown for a range: 24 hourly bars, or 7 or 30 daily bars, ending now."""
    if range_key == "24h":
        return now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    days = 7 if range_key == "7d" else 30
    return now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days - 1)


def build_report(rows, range_key, now=None):
    """Turn saved slots into what the Usage page shows: bars, totals and a table per adapter.

    rows: (slot start, adapter, downloaded, uploaded) tuples. Only adapters that count are in the bars and totals."""
    now = now or datetime.now()
    hourly = range_key == "24h"
    start = range_start(range_key, now)
    step = timedelta(hours=1) if hourly else timedelta(days=1)

    slots, by_start = [], {}
    moment = start
    while moment <= now:
        if hourly:
            label, detail = moment.strftime("%H:%M"), moment.strftime("%a %d %b, %H:00")
        else:
            label = moment.strftime("%a %d") if range_key == "7d" else moment.strftime("%d %b")
            detail = moment.strftime("%A %d %B")
        slot = {"start": moment, "label": label, "detail": detail, "down": 0, "up": 0}
        slots.append(slot)
        by_start[moment] = slot
        moment += step

    adapters = {}
    for bucket, name, down, up in rows:
        when = datetime.fromtimestamp(bucket)
        if when < start:
            continue
        counted = is_counted(name)
        entry = adapters.setdefault(name, {"name": name, "kind": classify_interface(name), "down": 0, "up": 0,
                                           "counted": counted})
        entry["down"] += down
        entry["up"] += up
        if counted:
            key = when.replace(minute=0, second=0, microsecond=0) if hourly else when.replace(
                hour=0, minute=0, second=0, microsecond=0)
            slot = by_start.get(key)
            if slot is not None:
                slot["down"] += down
                slot["up"] += up

    for slot in slots:
        slot["tooltip"] = "%s\nDownloaded %s\nUploaded %s" % (
            slot["detail"], format_bytes(slot["down"]), format_bytes(slot["up"]))

    down = sum(slot["down"] for slot in slots)
    up = sum(slot["up"] for slot in slots)
    busiest = max(slots, key=lambda slot: slot["down"] + slot["up"], default=None)
    if busiest is not None and busiest["down"] + busiest["up"] == 0:
        busiest = None
    return {
        "slots": slots,
        "down": down,
        "up": up,
        "total": down + up,
        "busiest": (busiest["detail"], busiest["down"] + busiest["up"]) if busiest else None,
        "adapters": sorted(adapters.values(), key=lambda a: -(a["down"] + a["up"])),
    }


def adapter_rows(adapters):
    """Rows for the per-adapter table (see RowTableModel for the row format)."""
    result = []
    for adapter in adapters:
        total = adapter["down"] + adapter["up"]
        cells = [adapter["name"], adapter["kind"], format_bytes(adapter["down"]), format_bytes(adapter["up"]),
                 format_bytes(total), "Yes" if adapter["counted"] else "No"]
        result.append({
            "key": adapter["name"],
            "cells": cells,
            "sort": [adapter["name"].lower(), adapter["kind"], adapter["down"], adapter["up"], total,
                     1 if adapter["counted"] else 0],
        })
    return result


# ---- Chart geometry (kept here so it can be tested without Qt) ----

_NICE_STEPS = (1, 2, 4, 8, 10, 20, 40, 80, 100, 200, 400, 800, 1000)


def nice_ceiling(value):
    """Round a byte count up to a tidy chart maximum such as 80 MB or 2 GB."""
    if value <= 0:
        return 1024
    exponent = min(int(math.log(value, 1024)), 4) if value >= 1024 else 0
    unit = 1024 ** exponent
    scaled = value / unit
    for step in _NICE_STEPS:
        if scaled <= step:
            return step * unit
    return 1024 * unit


def label_step(count, width, label_width=64):
    """Show a label under every n-th bar so labels never overlap."""
    return max(1, math.ceil(count / max(1, width // label_width)))