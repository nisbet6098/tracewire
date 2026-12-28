"""Keeps packet capture going in the background, whichever page is open."""

from PySide6.QtCore import QObject, QTimer

from .capture import CaptureController
from .connections import collect_connections
from .settings import Settings
from .traffic import make_lookup

RESOLVE_MS = 1500
SETTING_KEY = "capture_enabled"


class CaptureMonitor(QObject):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.controller = CaptureController()
        self.settings = Settings()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(RESOLVE_MS)

    def restore(self):
        """Start capturing again if it was on when Tracewire was last closed."""
        if self.settings.get(SETTING_KEY, False):
            self.controller.start()

    def start(self):
        started = self.controller.start()
        self.settings.set(SETTING_KEY, started)
        return started

    def stop(self):
        self.controller.stop()
        self.settings.set(SETTING_KEY, False)

    def shutdown(self):
        """Stop listening as the app closes. The saved on/off choice is left as it was."""
        self.controller.stop()

    def _tick(self):
        """Work out which program each conversation belongs to. This needs the connection list, so it runs here."""
        if not self.controller.running:
            return
        try:
            rows = collect_connections()
        except PermissionError:
            return
        self.controller.resolve(make_lookup(rows))