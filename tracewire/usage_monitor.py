"""Records usage in the background, all the time, whichever page is open."""

import sqlite3
import time

import psutil
from PySide6.QtCore import QObject, QTimer

from .usage import UsageRecorder, UsageStore

SAMPLE_MS = 5000
FLUSH_EVERY = 12  # save to the database every 12 readings (about a minute)


class UsageMonitor(QObject):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.recorder = UsageRecorder()
        self.error = ""
        self.store = None
        self._readings = 0
        try:
            self.store = UsageStore()
        except (sqlite3.Error, OSError) as error:
            self.error = "Usage history is switched off because its file could not be opened: %s" % error
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.sample)

    def start(self):
        if self.store is None:
            return
        try:
            self.store.prune()
        except sqlite3.Error:
            pass  # old data stays a little longer; not worth stopping for
        self.sample()
        self.timer.start(SAMPLE_MS)

    def sample(self):
        try:
            counters = {name: (c.bytes_recv, c.bytes_sent) for name, c in psutil.net_io_counters(pernic=True).items()}
        except OSError:
            return
        self.recorder.sample(counters, time.time())
        self._readings += 1
        if self._readings % FLUSH_EVERY == 0:
            self.flush()

    def flush(self):
        """Save everything recorded so far. Also runs when the app closes and before the Usage page draws."""
        if self.store is None:
            return
        rows = self.recorder.drain()
        if not rows:
            return
        try:
            self.store.add_many(rows)
            self.error = ""
        except sqlite3.Error as error:
            self.recorder.restore(rows)  # keep it and try again next time
            self.error = "Usage could not be saved: %s" % error

    def clear(self):
        """Delete all saved usage."""
        if self.store is None:
            return
        self.recorder.drain()
        try:
            self.store.clear()
            self.error = ""
        except sqlite3.Error as error:
            self.error = "Usage history could not be cleared: %s" % error