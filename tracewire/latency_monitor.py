"""Keeps the latency monitor running in the background, whichever page is open.

Every few seconds one ping goes to each target at the same time, on a background thread so the window never waits.
The targets come from the Network Map (your router and the routers beyond it), two well-known internet addresses,
and any targets you add yourself on the Latency page. Before the first network scan has finished, your router is
found from the route table instead.

It also notes whether this computer is on Wi-Fi (for the power-saving verdict), and passes a problem that lasts to
the alert engine (alert_engine, set by the main window), so it shows on the Alerts page and can pop up.

Each finished minute is summarised and saved to the history database (history, set by the main window), so the
Latency page can show the last hour, day or week.
"""

import threading
import time
from collections import deque

from PySide6.QtCore import QObject, QTimer, Signal

from . import latency, netmap
from .settings import Settings

POLL_MS = 400
KEY_CUSTOM = "latency_targets"
KEY_PAUSED = "latency_paused"


class LatencySnapshot:
    """A frozen copy of the monitor's state, safe to read from another thread (the Troubleshoot checks).
    It offers the same verdict(), tracker, wifi and range_summaries() the checks use."""

    def __init__(self, monitor):
        self._verdict = monitor.verdict()
        self.wifi = monitor.wifi
        self.tracker = latency.LatencyTracker(monitor.tracker.window)
        self.tracker.targets = list(monitor.tracker.targets)
        self.tracker.samples = {key: deque(series) for key, series in monitor.tracker.samples.items()}
        self._history = monitor.history

    def verdict(self, now=None):
        return self._verdict

    def range_summaries(self, seconds):
        end = int(time.time() // 60)
        start = end - seconds // 60
        saved = []
        if self._history is not None:
            try:
                saved = self._history.latency_since(start, [t["address"] for t in self.tracker.targets])
            except Exception:
                saved = []
        _series, _losses, summaries, _bucket = latency.history_view(self.tracker.targets, saved, start, end)
        return self.tracker.targets, summaries


class LatencyMonitor(QObject):
    changed = Signal()   # new results, or the list of targets changed

    def __init__(self, netmap_monitor, parent=None):
        super().__init__(parent)
        self.netmap = netmap_monitor
        self.settings = Settings()
        self.error = ""
        self.tracker = latency.LatencyTracker()
        custom = self.settings.get(KEY_CUSTOM, [])
        self.custom = [entry for entry in custom if isinstance(entry, dict) and entry.get("address")] \
            if isinstance(custom, list) else []
        self.paused = bool(self.settings.get(KEY_PAUSED, False))
        self.wifi = False            # this computer reaches the internet over Wi-Fi
        self.alarm = latency.LatencyAlarm()
        self.alert_engine = None     # the alert engine, so lasting problems show as alerts
        self.history = None          # the history database, for minute-by-minute latency
        self._saved_minute = None    # the last minute written to history
        self._gateway_guess = ""     # from the route table, until the Network Map has scanned
        self._netmap_version = None
        self._busy = False           # a round of pings is still running
        self._lock = threading.Lock()
        self._pending = []           # (time, results) waiting to be applied on the window's thread
        self._rebuild()

        self.round_timer = QTimer(self)
        self.round_timer.timeout.connect(self._round)
        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self._poll)
        self.netmap.changed.connect(self._netmap_changed)

    def start(self):
        self.round_timer.start(latency.INTERVAL_SECONDS * 1000)
        self.poll_timer.start(POLL_MS)
        QTimer.singleShot(1500, self._round)  # the first round soon after start-up

    # ---- targets ----

    def _gateway(self):
        return self.netmap.gateway_ip or self._gateway_guess

    def _gateway_name(self):
        """The name you gave your router on the Network Map, if any."""
        for device in getattr(self.netmap, "devices", {}).values():
            if device.get("is_gateway") and device.get("ip") == self._gateway():
                return device.get("nickname", "")
        return ""

    def _rebuild(self):
        self.tracker.set_targets(latency.build_targets(self._gateway(), self.netmap.upstream, self.custom,
                                                       self._gateway_name()))

    def verdict(self, now=None):
        """The verdict for the page: (level, headline, detail)."""
        if self.paused:
            return "waiting", "Paused", "Latency is not being measured. Press Resume to start again."
        return self.tracker.verdict(now, wifi=self.wifi)

    def _netmap_changed(self):
        version = getattr(self.netmap, "version", None)
        if version != self._netmap_version:
            self._netmap_version = version
            self._rebuild()
            self.changed.emit()

    def add_custom(self, text, label=""):
        """Add your own target. Returns (added, message)."""
        address, problem = latency.valid_target(text)
        if problem:
            return False, problem
        if any(entry["address"] == address for entry in self.custom) or \
                any(target["address"] == address for target in self.tracker.targets):
            return False, "%s is already being measured." % address
        if len(self.custom) >= latency.MAX_CUSTOM:
            return False, "You can add up to %d targets of your own." % latency.MAX_CUSTOM
        self.custom.append({"address": address, "label": (label or "").strip() or address})
        saved = self.settings.set(KEY_CUSTOM, self.custom)
        self._rebuild()
        self.changed.emit()
        if not saved:
            return True, "Added, but it could not be saved for next time: %s" % self.settings.error
        return True, "Added %s. Its first results arrive within a few seconds." % address

    def remove_custom(self, address):
        before = len(self.custom)
        self.custom = [entry for entry in self.custom if entry["address"] != address]
        if len(self.custom) == before:
            return False
        self.settings.set(KEY_CUSTOM, self.custom)
        self._rebuild()
        self.changed.emit()
        return True

    def is_custom(self, key):
        return any(entry["address"] == key for entry in self.custom)

    def set_paused(self, paused):
        self.paused = bool(paused)
        self.settings.set(KEY_PAUSED, self.paused)
        self._update_alert()
        self.changed.emit()

    def _update_alert(self):
        """Pass a lasting problem to the alert engine, or clear it (paused counts as no problem)."""
        alerts = self.alarm.update(self.verdict())
        if self.alert_engine is not None:
            self.alert_engine.set_external("latency", alerts)

    # ---- pinging ----

    def _round(self):
        if self.paused or self._busy:
            return
        self._busy = True
        addresses = [target["address"] for target in self.tracker.targets]
        need_gateway = not self._gateway()
        threading.Thread(target=self._work, args=(addresses, need_gateway), name="latency", daemon=True).start()

    def _work(self, addresses, need_gateway):
        gateway, wifi = "", None
        try:
            info = netmap.local_info()
            wifi = latency.is_wifi(info["interface"]) if info else None
            if need_gateway:
                local = netmap.local_address()
                gateway = netmap.find_gateway(local) if local else ""
                if gateway and gateway not in addresses:
                    addresses = [gateway] + addresses
            results = latency.ping_all(addresses)
            error = ""
        except Exception as problem:  # the monitor must never crash the app
            results, error = {}, "Latency could not be measured: %s" % problem
        with self._lock:
            self._pending.append((time.time(), results, gateway, error, wifi))
        self._busy = False

    def _poll(self):
        with self._lock:
            pending, self._pending = self._pending, []
        if not pending:
            return
        for moment, results, gateway, error, wifi in pending:
            self.error = error
            if wifi is not None:
                self.wifi = wifi
            if gateway and not self._gateway():
                self._gateway_guess = gateway
                self._rebuild()
            if results:
                self.tracker.record(results, moment)
        self._save_minutes()
        self._update_alert()
        self.changed.emit()

    def _save_minutes(self):
        """Write every minute that has finished since the last write. Failures never stop the monitor."""
        current = int(time.time() // 60)
        if self._saved_minute is None:
            self._saved_minute = current - 1  # the minute Tracewire started in is saved once it ends
            return
        if self.history is None:
            self._saved_minute = current - 1
            return
        for minute in range(max(self._saved_minute + 1, current - 10), current):
            try:
                self.history.add_latency(minute, self.tracker.minute_summaries(minute))
            except Exception:
                pass
        self._saved_minute = current - 1

    def _saved_view(self, seconds):
        end = int(time.time() // 60)
        start = end - seconds // 60
        targets = self.tracker.targets
        saved = []
        if self.history is not None:
            try:
                saved = self.history.latency_since(start, [target["address"] for target in targets])
            except Exception:
                saved = []
        return targets, latency.history_view(targets, saved, start, end)

    def snapshot(self):
        """A frozen copy for reading on another thread (see LatencySnapshot)."""
        return LatencySnapshot(self)

    def history_view(self, seconds):
        """Graph lines and table rows for the last `seconds`, from saved minutes. See latency.history_view."""
        targets, (series, losses, summaries, bucket) = self._saved_view(seconds)
        return series, losses, latency.history_rows(targets, summaries, self.tracker), bucket

    def range_summaries(self, seconds):
        """(targets, {key: summary}) over the last `seconds` of saved minutes, for the Troubleshoot page."""
        targets, (_series, _losses, summaries, _bucket) = self._saved_view(seconds)
        return targets, summaries
