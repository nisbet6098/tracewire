"""Reads the Threat News feeds in the background, whichever page is open (see news.py), and picks out new stories
that matter to this PC: from the NCSC, about your software, or about an exploited flaw you have."""

import threading
import time

from PySide6.QtCore import QObject, QTimer, Signal

from . import news as N
from .settings import Settings

KEY_ENABLED = "news_enabled"
KEY_SOURCES = "news_sources"           # {source key: on/off}; missing means on
KEY_POPUPS = "news_popups"
KEY_IGNORED = "news_ignored_keywords"  # keywords you untick: they no longer mark a story as about your software
CHECK_EVERY_MS = 10 * 60 * 1000
FIRST_CHECK_MS = 30 * 1000


class NewsMonitor(QObject):
    changed = Signal()
    important = Signal(list)              # new stories worth a pop-up: [(item, reasons)]
    _done = Signal(str, bool, str, list)  # from download threads: source, ok, message, new stories

    def __init__(self, vuln_monitor=None, parent=None, store=None):
        super().__init__(parent)
        self.vuln_monitor = vuln_monitor
        self.settings = Settings()
        self.enabled = bool(self.settings.get(KEY_ENABLED, True))
        self.popups = bool(self.settings.get(KEY_POPUPS, True))
        chosen = self.settings.get(KEY_SOURCES, {})
        self.chosen = chosen if isinstance(chosen, dict) else {}
        ignored = self.settings.get(KEY_IGNORED, [])
        self.ignored = set(ignored) if isinstance(ignored, list) else set()
        self.store = store or N.NewsStore()
        self.updating = set()
        self.messages = {}
        self._done.connect(self._on_done)
        if vuln_monitor is not None:
            vuln_monitor.changed.connect(self._vulns_changed)  # relevance follows installed software and KEV
        self._kev_synced = None
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_due)
        self.timer.start(CHECK_EVERY_MS)
        QTimer.singleShot(FIRST_CHECK_MS, self.update_due)

    # ---- which feeds ----

    def source_on(self, key):
        return bool(self.chosen.get(key, True))

    def active_sources(self):
        return [source["key"] for source in N.SOURCES if self.source_on(source["key"])]

    def feed_sources(self):
        """The active sources read from the internet (the KEV additions are made on this PC)."""
        return [key for key in self.active_sources() if N.BY_KEY[key]["url"]]

    def set_source(self, key, on):
        self.chosen[key] = bool(on)
        self.settings.set(KEY_SOURCES, self.chosen)
        if on:
            self.update_due()
        self.changed.emit()

    def set_enabled(self, enabled):
        self.enabled = bool(enabled)
        self.settings.set(KEY_ENABLED, self.enabled)
        if self.enabled:
            self.update_due()
        self.changed.emit()

    def set_popups(self, on):
        self.popups = bool(on)
        self.settings.set(KEY_POPUPS, self.popups)

    # ---- downloads ----

    def update_due(self):
        if not self.enabled:
            return
        now = time.time()
        self.sync_kev()
        for key in self.feed_sources():
            if key not in self.updating and self.store.due(key, now):
                self._start(key)

    def update_now(self):
        if not self.enabled:
            return "News is switched off. Tick \"Read news feeds\" first."
        now = time.time()
        started = []
        self.sync_kev(force=True)
        for key in self.feed_sources():
            if key not in self.updating and self.store.can_update_now(key, now):
                self._start(key)
                started.append(N.BY_KEY[key]["name"])
        return ("Updating %d feed%s." % (len(started), "" if len(started) == 1 else "s")) if started else \
            "Every feed was read in the last few minutes. Try again a little later."

    def _start(self, key):
        self.updating.add(key)

        def work():
            try:
                ok, message, new = self.store.update(key, time.time())
            except Exception as problem:   # a feed must never stop the app
                ok, message, new = False, str(problem), []
            self._done.emit(key, ok, message, new)

        threading.Thread(target=work, daemon=True).start()
        self.changed.emit()

    def _on_done(self, key, ok, message, new):
        self.updating.discard(key)
        self.messages[key] = message
        if new and self.popups:
            worth = []
            for item in new:
                reasons = self.reasons(item)
                if any(level == "bad" for level, _text in reasons) or \
                        (N.BY_KEY[key]["group"] == N.UK and key == "ncsc_news") or \
                        (reasons and N.BY_KEY[key]["group"] in (N.UK, N.GOV, N.VENDOR)):
                    worth.append((item, reasons))
            if worth:
                self.important.emit(worth)
        self.changed.emit()

    def _vulns_changed(self):
        self.sync_kev()
        self.changed.emit()

    def sync_kev(self, force=False):
        """Make the "CISA adds ... to its catalog" stories from the KEV list (only when it changed)."""
        if self.vuln_monitor is None or not self.source_on("cisa_kev"):
            return
        kev = self.vuln_monitor.store.kev
        marker = (len(kev), kev[0].get("added", "") if kev else "")
        if not kev or (marker == self._kev_synced and not force):
            return
        self._kev_synced = marker
        self.store.add_local("cisa_kev", N.kev_items(kev))

    # ---- what a story means here ----

    def all_keywords(self):
        """{keyword: program} from the installed programs, before your unticked ones are taken out."""
        software = getattr(self.vuln_monitor, "software", []) if self.vuln_monitor is not None else []
        return N.software_keywords(software)

    def keywords(self):
        return {word: program for word, program in self.all_keywords().items() if word not in self.ignored}

    def set_keyword(self, keyword, on):
        if on:
            self.ignored.discard(keyword)
        else:
            self.ignored.add(keyword)
        self.settings.set(KEY_IGNORED, sorted(self.ignored))
        self.changed.emit()

    def cve_sets(self):
        if self.vuln_monitor is None:
            return set(), set()
        kev = {entry["cve"] for entry in self.vuln_monitor.store.kev}
        pc = {cve for cve, applied in self.vuln_monitor.applies.items() if applied.get("state") == "update"}
        return kev, pc

    def reasons(self, item, keywords=None, cves=None):
        kev, pc = cves if cves is not None else self.cve_sets()
        return N.relevance(item, keywords if keywords is not None else self.keywords(), kev, pc)

    def unread_count(self):
        return self.store.unread(self.active_sources())
