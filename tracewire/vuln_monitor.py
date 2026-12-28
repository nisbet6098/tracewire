"""Keeps the vulnerability lists up to date in the background and checks them against this computer's software,
whichever page is open (see vulns.py). Exploited flaws that affect you become alerts on the Alerts page."""

import threading
import time

from PySide6.QtCore import QObject, QTimer, Signal

from . import vulns as V
from .settings import Settings

KEY_ENABLED = "vuln_feeds_enabled"
CHECK_EVERY_MS = 10 * 60 * 1000          # look for due downloads every 10 minutes
RESCAN_EVERY_MS = 6 * 3600 * 1000        # read the installed programs again every 6 hours
FIRST_CHECK_MS = 20 * 1000               # wait a little after start-up, so opening Tracewire stays quick


class VulnMonitor(QObject):
    changed = Signal()
    nvd_ready = Signal(str, str)          # cve, problem ("" when the details arrived)
    _done = Signal(str, bool, str)        # from download threads: source, ok, message
    _scanned = Signal(object, object)     # from the scan thread: software list, last Windows update

    def __init__(self, alert_monitor=None, parent=None, store=None):
        super().__init__(parent)
        self.alert_monitor = alert_monitor
        self.settings = Settings()
        self.enabled = bool(self.settings.get(KEY_ENABLED, True))
        self.store = store or V.VulnStore()
        self.software = []
        self.last_update = None
        self.scanned = False
        self.windows = V.windows_info()
        self.matched = {}         # which exploited flaws are about this PC's software or Windows (vulns.analyse)
        self.applies = {}         # the same, assessed: needs attention, fixed or likely fixed (vulns.assess_all)
        self.updating = set()
        self.messages = {}
        self.scanning = False
        self.nvd = V.NvdQueue(self.store, lambda cve, problem: self.nvd_ready.emit(cve, problem))
        self._done.connect(self._on_done)
        self.nvd_ready.connect(self._nvd_arrived)
        self._scanned.connect(self._on_scanned)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_due)
        self.timer.start(CHECK_EVERY_MS)
        self.rescan_timer = QTimer(self)
        self.rescan_timer.timeout.connect(self.scan)
        self.rescan_timer.start(RESCAN_EVERY_MS)
        QTimer.singleShot(FIRST_CHECK_MS, self._first)

    def _first(self):
        self.scan()
        self.update_due()

    # ---- what is installed ----

    def scan(self):
        """Read the installed programs and the last Windows update (in the background)."""
        if self.scanning:
            return
        self.scanning = True

        def work():
            try:
                software = V.installed_software()
            except Exception:
                software = []
            try:
                last = V.last_windows_update()
            except Exception:
                last = None
            self._scanned.emit(software, last)

        threading.Thread(target=work, daemon=True).start()
        self.changed.emit()

    def _on_scanned(self, software, last):
        self.scanning = False
        self.scanned = True
        self.software = software or []
        self.last_update = last
        self.analyse()

    # ---- downloads ----

    def set_enabled(self, enabled):
        self.enabled = bool(enabled)
        self.settings.set(KEY_ENABLED, self.enabled)
        if self.enabled:
            self.update_due()
        self.changed.emit()

    def update_due(self):
        if not self.enabled:
            return
        now = time.time()
        for source in V.SOURCES:
            if source not in self.updating and self.store.due(source, now):
                self._start(source)

    def update_now(self):
        """Download every source that has not just been downloaded. Returns a message for the page."""
        if not self.enabled:
            return "Downloads are switched off. Tick \"Download vulnerability lists\" first."
        now = time.time()
        started, waiting = [], []
        for source in V.SOURCES:
            if source in self.updating:
                continue
            if self.store.can_update_now(source, now):
                self._start(source)
                started.append(V.SOURCES[source]["name"])
            else:
                waiting.append(V.SOURCES[source]["name"])
        if self.scanned and not self.scanning:
            self.scan()
        if started:
            return "Updating: %s." % ", ".join(started)
        return "Everything was updated in the last few minutes. Try again a little later." if waiting else ""

    def _start(self, source):
        self.updating.add(source)

        def work():
            try:
                ok, message = self.store.update(source, time.time())
            except Exception as problem:   # a download must never stop the app
                ok, message = False, str(problem)
            self._done.emit(source, ok, message)

        threading.Thread(target=work, daemon=True).start()
        self.changed.emit()

    def _on_done(self, source, ok, message):
        self.updating.discard(source)
        self.messages[source] = message
        if source == "kev" and ok:
            self.analyse()
        else:
            self.changed.emit()

    # ---- results ----

    def analyse(self):
        """Match the exploited flaws to this computer, then assess them."""
        if not self.scanned:
            self.changed.emit()
            return
        self.matched = V.analyse(self.store.kev, self.software, self.last_update)
        self.reassess()
        # Fetch NVD version details for flaws that need attention, so a proven-fixed version stops counting.
        self.nvd.request_many([cve for cve, applied in self.applies.items()
                               if applied["state"] == V.UPDATE and not applied["windows"]])

    def reassess(self):
        """Work out what each matched flaw means now (cheap: done again whenever NVD details arrive), and pass any
        alerts to the Alerts page."""
        self.applies = V.assess_all(self.matched, self.store.kev, self.store.nvd, self.last_update)
        if self.alert_monitor is not None:
            self.alert_monitor.engine.set_external("vuln", V.alerts_for(self.store.kev, self.applies,
                                                                        self.last_update))
        self.changed.emit()

    def _nvd_arrived(self, cve, problem):
        if not problem and cve in self.matched:
            self.reassess()

    def request_nvd(self, cve):
        """Fetch NVD details for one CVE if they are not saved yet. False if nothing needs fetching."""
        return self.nvd.request(cve)

    def source_status(self, source):
        status = self.store.status(source)
        status["updating"] = source in self.updating
        return status
