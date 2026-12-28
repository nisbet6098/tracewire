"""Keeps the threat feeds up to date and checks every live connection against them, in the background.

Downloads happen on a background thread when a feed is due (see threatfeeds.py for how often). Every few seconds
the latest connection list (from the alert monitor) is checked against the feeds; matches become High alerts on the
Alerts page through the alert engine, and so can pop up. Nothing is ever blocked.

It also reads Windows' DNS cache every minute (see dnscache.py), so matches can say which name an address was looked
up as, and re-checks saved History whenever the feeds are loaded or updated: a past connection to an address that is
listed now is reported through the findings signal and becomes a detection in the Threat Center.
"""

import threading
import time

from PySide6.QtCore import QObject, QTimer, Signal

from . import dnscache, threatfeeds
from .settings import Settings

CHECK_MS = 3000          # how often live connections are checked
DUE_CHECK_MS = 60_000    # how often feeds are checked for being due
POLL_MS = 500
DNS_MS = 60_000          # how often Windows' DNS cache is read
FIRST_RECHECK_MS = 20_000  # History is re-checked this long after start-up, then after every feed update
HISTORY_LIMIT = 20_000   # saved connection records re-checked at most
KEY_ENABLED = "threat_feeds"
KEY_AUTH = "abusech_auth_key"


class ThreatMonitor(QObject):
    changed = Signal()   # feeds updated, or matches changed
    findings = Signal(list)  # past connections to listed addresses found in History: [alert]

    def __init__(self, alert_monitor, parent=None):
        super().__init__(parent)
        self.alert_monitor = alert_monitor
        self.settings = Settings()
        saved = self.settings.get(KEY_ENABLED, {})
        self.enabled = {key: bool(saved.get(key, True)) if isinstance(saved, dict) else True
                        for key in threatfeeds.FEEDS}
        self.store = threatfeeds.FeedStore()
        self.matcher = self.store.matcher(self.enabled)
        self.matches = {}      # current alerts, {key: alert}
        self.updating = set()  # feeds being downloaded now
        self.message = ""
        self._lock = threading.Lock()
        self._finished = []    # (feed, ok, message) from the download thread
        self.dns = dnscache.DnsNames()
        self.history = None    # the history database, set by the main window
        self._dns_busy = False
        self._dns_pairs = None  # lookups read by the DNS thread, waiting to be applied
        self.last_recheck = None
        self.dns_timer = QTimer(self)
        self.dns_timer.timeout.connect(self.read_dns)

        self.check_timer = QTimer(self)
        self.check_timer.timeout.connect(self.check)
        self.due_timer = QTimer(self)
        self.due_timer.timeout.connect(self.update_due)
        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self._poll)

    def start(self):
        self.check_timer.start(CHECK_MS)
        self.due_timer.start(DUE_CHECK_MS)
        self.poll_timer.start(POLL_MS)
        self.dns_timer.start(DNS_MS)
        QTimer.singleShot(5000, self.update_due)  # shortly after start-up
        QTimer.singleShot(2000, self.read_dns)
        QTimer.singleShot(FIRST_RECHECK_MS, self.recheck_history)

    # ---- settings ----

    @property
    def auth_key(self):
        return str(self.settings.get(KEY_AUTH, "") or "")

    def set_auth_key(self, key):
        """Save the abuse.ch key and try the abuse.ch feeds with it straight away."""
        saved = self.settings.set(KEY_AUTH, (key or "").strip())
        self._start([name for name, feed in threatfeeds.FEEDS.items() if feed["abusech"] and self._usable(name)])
        return saved

    def set_enabled(self, feed, on):
        self.enabled[feed] = bool(on)
        saved = self.settings.set(KEY_ENABLED, self.enabled)
        self.matcher = self.store.matcher(self.enabled)
        self.check()
        self.changed.emit()
        return saved

    # ---- downloading ----

    def _usable(self, key):
        """Switched on, not already downloading, and has a key if it needs one."""
        return (self.enabled[key] and key not in self.updating
                and (not threatfeeds.FEEDS[key].get("needs_key") or bool(self.auth_key)))

    def update_due(self):
        due = [key for key in threatfeeds.FEEDS if self._usable(key) and self.store.due(key)]
        self._start(due)

    def update_now(self):
        """Fetch every switched-on feed that has not been tried in the last hour. Returns a message."""
        allowed = [key for key in threatfeeds.FEEDS if self._usable(key) and self.store.can_update_now(key)]
        waiting = [threatfeeds.FEEDS[key]["name"] for key in threatfeeds.FEEDS
                   if self._usable(key) and key not in allowed]
        self._start(allowed)
        if not allowed and waiting:
            return ("Recently updated: Spamhaus can be fetched once an hour and Feodo Tracker every 5 minutes; "
                    "try again later.")
        if waiting:
            return "Updating. %s was fetched in the last hour, so it waits." % ", ".join(waiting)
        return "Updating..." if allowed else "Nothing to update."

    def _start(self, keys):
        if not keys:
            return
        self.updating.update(keys)
        auth_key = self.auth_key
        threading.Thread(target=self._work, args=(list(keys), auth_key), name="threatfeeds", daemon=True).start()
        self.changed.emit()

    def _work(self, keys, auth_key):
        for key in keys:
            try:
                ok, message = self.store.update(key, auth_key)
            except Exception as problem:  # a feed must never crash the app
                ok, message = False, "Update failed: %s" % problem
            with self._lock:
                self._finished.append((key, ok, message))

    def _poll(self):
        with self._lock:
            finished, self._finished = self._finished, []
            pairs, self._dns_pairs = self._dns_pairs, None
        if pairs is not None:
            self.dns.add(pairs)
            self._dns_findings()
        if not finished:
            return
        for key, _ok, _message in finished:
            self.updating.discard(key)
        self.matcher = self.store.matcher(self.enabled)
        self.check()
        if any(ok for _key, ok, _message in finished):
            self.recheck_history()  # new entries may match connections made before they were listed
            self._dns_findings()
        self.changed.emit()

    # ---- DNS names ----

    def read_dns(self):
        if self._dns_busy:
            return
        self._dns_busy = True
        threading.Thread(target=self._read_dns_work, name="dnscache", daemon=True).start()

    def _read_dns_work(self):
        try:
            pairs = dnscache.read_cache()
        except Exception:
            pairs = []
        with self._lock:
            self._dns_pairs = pairs
        self._dns_busy = False

    def _dns_findings(self):
        """Lookups of listed domains in the DNS cache become findings (detections in the Threat Center)."""
        try:
            found = threatfeeds.dns_findings(self.dns, self.matcher)
        except Exception:
            found = []
        if found:
            self.findings.emit(found)

    # ---- re-checking History ----

    def recheck_history(self):
        """Check every saved connection against the feeds; report past connections to listed addresses."""
        if self.history is None or self.matcher.size == 0:
            return []
        try:
            contacts = self.history.contacts_since("", HISTORY_LIMIT)
            found = threatfeeds.history_findings(contacts, self.matcher, self.dns)
        except Exception:
            return []
        self.last_recheck = time.time()
        if found:
            self.findings.emit(found)
        return found

    # ---- matching ----

    def check(self):
        """Check the latest connections against the feeds and report matches to the alert engine."""
        try:
            matches = threatfeeds.match_alerts(self.alert_monitor.rows, self.matcher, self.dns)
        except Exception:
            matches = {}
        self.alert_monitor.engine.set_external("threat", matches)
        if set(matches) != set(self.matches):
            self.matches = matches
            self.changed.emit()
        else:
            self.matches = matches

    def lookup(self, text):
        """Matches for an address or a domain typed on the Feeds tab."""
        text = text.strip()
        found = self.matcher.lookup(text)
        return found or self.matcher.lookup_domain(text)

    # ---- for the page ----

    def feed_status(self, now=None):
        """[{"key", "name", "what", "enabled", "count", "updated", "next", "error", "updating"}]."""
        now = time.time() if now is None else now
        rows = []
        for key, feed in threatfeeds.FEEDS.items():
            info = self.store.state.get(key, {})
            fetched = info.get("fetched")
            parsed = self.store.parsed.get(key)
            rows.append({
                "key": key, "name": feed["name"], "what": feed["what"], "enabled": self.enabled[key],
                "count": len(parsed[0]) if parsed else 0,
                "updated": fetched, "every_hours": feed["every_hours"],
                "next": (fetched + feed["every_hours"] * 3600) if fetched else None,
                "error": threatfeeds.NEEDS_KEY if feed.get("needs_key") and not self.auth_key else info.get("error", ""),
                "needs_key": bool(feed.get("needs_key")) and not self.auth_key, "updating": key in self.updating,
            })
        return rows
