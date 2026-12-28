"""Runs network scans in the background, keeps the list of devices, and spots devices that are new."""

import threading
from datetime import datetime

from PySide6.QtCore import QObject, QTimer, Signal

from . import netmap
from .device_book import DeviceBook, from_text
from .settings import Settings

SCAN_CHOICES = (0, 2, 5, 15)   # minutes between automatic scans. 0 means never.
DEFAULT_SCAN_MINUTES = 5
FIRST_SCAN_DELAY_MS = 4000     # the first automatic scan, a few seconds after Tracewire starts
SETTING_KEY = "netmap_scan_minutes"


class NetMapMonitor(QObject):
    changed = Signal()          # sent when the status or the devices change
    scan_completed = Signal()   # sent when a scan that you asked for has finished without errors
    devices_joined = Signal(list)   # names of devices that are new on your network

    def __init__(self, parent=None):
        super().__init__(parent)
        self.devices = {}        # key -> device (see netmap.make_device)
        self.last_joined = []    # keys of the devices in the latest devices_joined signal
        self.upstream = []       # routers between your gateway and the internet, nearest first
        self.internet_ip = ""
        self.gateway_ip = ""
        self.local_ip = ""
        self.network = ""
        self.network_id = ""
        self.error = ""
        self.status = "Not scanned yet."
        self.scanning = False
        self.last_scan = None
        self.version = 0         # goes up whenever the map needs redrawing

        # Names you have given to devices and routers: {device key or "hop:address": name}
        self.settings = Settings()
        saved = self.settings.get("device_names", {})
        self.nicknames = dict(saved) if isinstance(saved, dict) else {}

        # Every device seen before, so the table is not empty when Tracewire starts
        self.book = DeviceBook()
        self.history = None  # set by the main window: where "device joined" events are recorded
        self.network_id = self.book.last_network
        self.devices = self.book.offline_devices(self.network_id)
        self._apply_book()
        if self.devices:
            self.status = "Showing devices from your last scan. A new scan starts shortly."

        self._progress = ""
        self._result = None
        self._quiet = False
        self._timer = QTimer(self)
        self._timer.setInterval(300)
        self._timer.timeout.connect(self._poll)

        self._auto = QTimer(self)
        self._auto.timeout.connect(self._auto_scan)

    # ---- automatic scanning ----

    @property
    def scan_minutes(self):
        try:
            minutes = int(self.settings.get(SETTING_KEY, DEFAULT_SCAN_MINUTES))
        except (TypeError, ValueError):
            minutes = DEFAULT_SCAN_MINUTES
        return minutes if minutes in SCAN_CHOICES else DEFAULT_SCAN_MINUTES

    def start(self):
        """Begin scanning in the background: once soon, then every few minutes (see Settings)."""
        self._restart_auto()
        if self.scan_minutes:
            QTimer.singleShot(FIRST_SCAN_DELAY_MS, self._auto_scan)

    def set_scan_minutes(self, minutes):
        saved = self.settings.set(SETTING_KEY, minutes)
        self._restart_auto()
        return saved

    def _restart_auto(self):
        self._auto.stop()
        if self.scan_minutes:
            self._auto.start(self.scan_minutes * 60 * 1000)

    def _auto_scan(self):
        if self.scan_minutes and not self.scanning:
            self.scan(quiet=True)

    # ---- scanning ----

    def scan(self, quiet=False):
        """Starts a scan, unless one is already running. quiet=True is for automatic rescans, which
        should not make a sound when they finish."""
        if self.scanning:
            return
        self._quiet = quiet
        self.scanning = True
        self._result = None
        self._progress = "Starting"
        self.status = "Scanning: starting"
        threading.Thread(target=self._work, name="network-scan", daemon=True).start()
        self._timer.start()
        self.changed.emit()

    def _set_progress(self, text):
        self._progress = text

    def _work(self):
        try:
            result = netmap.discover(self._set_progress)
        except Exception as problem:  # a scan must never crash the app
            result = {"error": "The scan failed: %s" % problem}
        self._result = result

    def _poll(self):
        result = self._result
        if result is None:
            self.status = "Scanning: %s" % self._progress.lower()
            self.changed.emit()
            return

        self._timer.stop()
        self.scanning = False
        self.error = result.get("error", "")
        joined = []
        if self.error:
            self.status = self.error
        else:
            network_id = netmap.network_id(result)
            if network_id != self.network_id:
                self.devices = {}  # you have joined a different network, so the old devices are not here
                self.network_id = network_id
            self.network = result["network"]
            self.local_ip = result["local_ip"]
            self.gateway_ip = result["gateway"]
            self.upstream = result["upstream"]
            self.internet_ip = result["internet_ip"]
            now = datetime.now()
            joined = self.book.record(result["devices"], now, network_id)
            if self.history is not None:
                for device in joined:
                    try:
                        self.history.add_device_event("joined", device, now)
                    except Exception:
                        pass
            netmap.merge_devices(self.devices, result["devices"], now)
            self._apply_book()
            self.version += 1
            self.last_scan = now
            online = sum(1 for device in self.devices.values() if device["online"])
            self.status = "Last scan %s. %d device%s online." % (
                self.last_scan.strftime("%H:%M:%S"), online, "" if online == 1 else "s")
            if self.book.error:
                self.status += " " + self.book.error
        self.changed.emit()
        if joined:
            self.last_joined = [device["key"] for device in joined]  # which devices, for a pop-up click
            self.devices_joined.emit([netmap.display_name(device) for device in joined])
        if not self.error and not self._quiet:
            self.scan_completed.emit()

    # ---- your own names and your list of known devices ----

    def set_nickname(self, key, name):
        """Gives a device or router a name of your own. An empty name removes it."""
        name = name.strip()[:40]
        if name:
            self.nicknames[key] = name
        else:
            self.nicknames.pop(key, None)
        saved = self.settings.set("device_names", self.nicknames)
        self._apply_nicknames()
        self.version += 1
        if not saved:
            self.status = "The name could not be saved, so it will be forgotten when you quit."
        self.changed.emit()

    def _apply_nicknames(self):
        for key, device in self.devices.items():
            device["nickname"] = self.nicknames.get(key, "")
        for hop in self.upstream:
            hop["nickname"] = self.nicknames.get("hop:" + hop["ip"], "")

    def _apply_book(self):
        """Take 'first seen' and 'marked as known' from the saved list, and apply your names."""
        for key, device in self.devices.items():
            entry = self.book.entry(key) if self.network_id == self.book.last_network else None
            if entry is not None:
                device["first_seen"] = from_text(entry.get("first_seen"))
                device["approved"] = bool(entry.get("approved"))
            else:
                device.setdefault("approved", True)
        self._apply_nicknames()

    def new_devices(self):
        """Devices you have not marked as known yet."""
        return [device for device in self.devices.values() if not device.get("approved", True)]

    def approve(self, key):
        """Mark one device as known."""
        self.book.approve(key)
        self._after_approval()

    def approve_all(self):
        self.book.approve_all()
        self._after_approval()

    def _after_approval(self):
        self._apply_book()
        self.version += 1
        if self.book.error:
            self.status = self.book.error
        self.changed.emit()

