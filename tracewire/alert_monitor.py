"""Checks for alerts in the background, all the time, whichever page is open."""

from PySide6.QtCore import QObject, QTimer, Signal

from .alert_rules import AlertRules
from .alerts import AlertEngine
from .connections import collect_connections
from .settings import Settings

CHECK_MS = 3000


class AlertMonitor(QObject):
    changed = Signal()  # sent after every check

    def __init__(self, parent=None, recorder=None):
        super().__init__(parent)
        self.rules = AlertRules(Settings())
        self.engine = AlertEngine(self.rules)
        self.recorder = recorder  # writes connections and alerts to the history database
        if recorder is not None:
            try:
                for alert in recorder.load_alerts():  # alerts from earlier sessions, shown as cleared
                    self.engine.alerts[alert["key"]] = alert
            except Exception:  # history must never stop the app
                pass
        self.error = ""
        self.rows = []  # the latest connection list, kept for the Investigate window
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.check)

    def start(self):
        self.check()
        self.timer.start(CHECK_MS)

    def check(self):
        try:
            rows = collect_connections()
        except PermissionError as error:
            self.error = str(error)
        else:
            self.error = ""
            self.rows = rows
            self.engine.evaluate(rows)
            if self.recorder is not None:
                try:
                    self.recorder.observe(rows, self.engine.alerts)
                except Exception:
                    pass
        self.changed.emit()

    def clear_history(self):
        self.engine.clear_history()
        self.changed.emit()

    def rules_changed(self):
        """Call after changing self.rules, so the alert list updates straight away."""
        self.check()
