"""The Investigate window: everything Tracewire knows about one alert, in one place.

Opened from the Alerts page (the Investigate button, or double-click an alert). It reads only what is already on
this computer and never blocks or changes anything. The gathering itself lives in investigate.py (no Qt there).
"""

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QPushButton, QTextBrowser, QVBoxLayout

from . import APP_NAME
from .investigate import build_report, report_html, report_text
from .theme import PALETTE

_STYLE = """
QDialog { background: %(bg)s; }
QTextBrowser {
    background: %(panel)s;
    border: 1px solid %(line)s;
    border-radius: 8px;
    padding: 10px;
}
""" % PALETTE


class InvestigateDialog(QDialog):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.key = None
        self.fallback = None  # a saved copy of the alert (from the Threat Center) for when it is no longer live
        self.report = None
        self.geo = None
        try:  # saved country/owner answers from the Locations page; no new lookups are made from here
            from .geoip import GeoCache
            self.geo = GeoCache()
        except Exception:
            self.geo = None

        self.setWindowTitle("Investigate - %s" % APP_NAME)
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.resize(980, 720)
        self.setStyleSheet(_STYLE)

        self.heading = QLabel("")
        self.heading.setObjectName("pageTitle")
        self.heading.setWordWrap(True)
        self.browser = QTextBrowser()
        self.browser.setOpenLinks(False)

        refresh_button = self._button("Refresh")
        refresh_button.setToolTip("Read the connections, history and process details again.")
        refresh_button.clicked.connect(self.refresh)
        copy_button = self._button("Copy report")
        copy_button.setToolTip("Copy everything on this page as text, for your notes or a ticket.")
        copy_button.clicked.connect(self._copy)
        close_button = self._button("Close")
        close_button.clicked.connect(self.close)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")

        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        buttons.addWidget(refresh_button)
        buttons.addWidget(copy_button)
        buttons.addWidget(self.status, 1)
        buttons.addWidget(close_button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)
        layout.addWidget(self.heading)
        layout.addWidget(self.browser, 1)
        layout.addLayout(buttons)

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def investigate(self, key, fallback=None):
        """Show the alert with this key, and bring the window to the front.
        fallback: a saved alert to use if the alert engine no longer has it (it cleared long ago)."""
        self.key = key
        self.fallback = fallback
        self.refresh()
        self.show()
        self.raise_()
        self.activateWindow()

    def refresh(self):
        alert = self.monitor.engine.alerts.get(self.key) or self.fallback
        if alert is None:
            self.heading.setText("This alert is no longer on the list")
            self.browser.setHtml("<p style='color:%s;'>It may have been cleared from history, ignored, or its "
                                 "program trusted.</p>" % PALETTE["muted"])
            self.report = None
            return
        recorder = getattr(self.monitor, "recorder", None)
        history_db = recorder.db if recorder is not None else None
        try:
            self.report = build_report(alert, self.monitor.rows, history_db, self.geo,
                                       names=getattr(self.monitor, "dns_names", None))
        except Exception as problem:  # investigating must never crash the app
            self.report = None
            self.heading.setText(alert.get("title", "Alert"))
            self.browser.setHtml("<p style='color:%s;'>The details could not be gathered: %s</p>"
                                 % (PALETTE["bad"], problem))
            return
        self.heading.setText(self.report["title"])
        scroll = self.browser.verticalScrollBar().value()
        self.browser.setHtml(report_html(self.report, PALETTE))
        self.browser.verticalScrollBar().setValue(scroll)  # a refresh keeps your place
        self.status.setText("Updated %s" % self.report["made"].split(" ")[-1])

    def _copy(self):
        if self.report is None:
            return
        QGuiApplication.clipboard().setText(report_text(self.report))
        self.status.setText("Report copied to the clipboard")
        QTimer.singleShot(4000, lambda: self.status.setText(""))
