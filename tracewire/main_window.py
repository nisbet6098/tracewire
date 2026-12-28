"""The main application window: sidebar navigation plus a stack of pages.

Closing the window hides Tracewire to the system tray, so monitoring carries on in the background.
Quit from the tray icon's right-click menu. New alerts and new devices can pop up a Windows notification;
clicking it opens the page it is about. Choices for both are on the Settings page."""

import sys

from PySide6.QtCore import QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QTabBar,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, __version__
from .alert_monitor import AlertMonitor
from .alerts_page import AlertsPage
from .capture_monitor import CaptureMonitor
from .elevation import OPEN_TRAFFIC
from .connections_page import ConnectionsPage
from .export_page import ExportPage
from .history import HistoryDB, HistoryRecorder
from .history_page import HistoryPage
from .latency_monitor import LatencyMonitor
from .latency_page import LatencyPage
from .hosts_page import HostsPage
from .interfaces_page import InterfacesPage
from .locations_page import LocationsPage
from .netmap_monitor import NetMapMonitor
from .netmap_page import NetMapPage
from .notifications import TARGET_ALERTS, TARGET_DEVICES, AlertNotifier, device_popup
from .overview_page import OverviewPage
from .protocols_page import ProtocolsPage
from .settings_page import SettingsPage
from .sidebar import Sidebar
from .tools_page import ToolsPage
from .sound_manager import SoundManager
from .sounds import alert_sound
from .speedtest_page import SpeedTestPage
from .detection_monitor import DetectionMonitor
from .threat_center_page import ThreatCenterPage
from .threat_monitor import ThreatMonitor
from .vuln_monitor import VulnMonitor
from .news_monitor import NewsMonitor
from .traffic_page import TrafficPage
from .troubleshoot_page import TroubleshootPage
from .tray import TrayIcon
from .usage_monitor import UsageMonitor
from .usage_page import UsagePage

# (sidebar label, one-line description shown under the page title)
SECTIONS = [
    ("Overview", "Live traffic at a glance"),
    ("Traffic", "How much data each program and host really uses"),
    ("Connections", "Every active conversation on this computer"),
    ("Hosts", "Who this computer is talking to"),
    ("Locations", "Where connections go and who owns the other end"),
    ("Network Map", "Your router, your devices and the way out to the internet"),
    ("Latency", "How quickly your router, the routers beyond it and the internet answer"),
    ("Protocols", "Traffic broken down by protocol and port"),
    ("Interfaces", "Wi-Fi, Ethernet and other network adapters"),
    ("Usage", "How much data this computer uses over time"),
    ("History", "What this computer talked to, kept on this computer"),
    ("Speed Test", "Check your internet download and upload speed"),
    ("Troubleshoot", "Find out why something is not working, step by step"),
    ("Alerts", "Traffic that looks unusual"),
    ("Threat Center", "Detect, triage and investigate threats"),
    ("Network tools", "Ping, trace and look up: Windows' own network tools, in a console"),
    ("Web checks", "Check a website: its HTTP headers, redirects and TLS certificate"),
    ("Wi-Fi tools", "Your Wi-Fi adapter, nearby networks and signal, read from Windows"),
    ("Settings", "Themes, alert rules, and exporting data"),
]

# Pages that are finished. Anything not listed here gets a placeholder until its step.
PAGES = {
    "Overview": OverviewPage,
    "Connections": ConnectionsPage,
    "Hosts": HostsPage,
    "Locations": LocationsPage,
    "Protocols": ProtocolsPage,
    "Interfaces": InterfacesPage,
    "Speed Test": SpeedTestPage,
}


class SettingsHost(QWidget):
    """Settings and Export data, as two tabs of one page (Settings sits on its own at the bottom of the sidebar)."""

    def __init__(self, settings_page, export_page, parent=None):
        super().__init__(parent)
        from .threat_center_page import tab_style
        self.bar = QTabBar()
        self.bar.setDocumentMode(True)
        self.bar.setDrawBase(False)
        self.bar.setStyleSheet(tab_style())
        self.stack = QStackedWidget()
        for name, page in (("Settings", settings_page), ("Export data", export_page)):
            self.bar.addTab(name)
            self.stack.addWidget(page)
        self.bar.currentChanged.connect(self.stack.setCurrentIndex)
        bar_row = QHBoxLayout()
        bar_row.setContentsMargins(28, 14, 28, 0)     # lines up with the pages' own margins
        bar_row.addWidget(self.bar)
        bar_row.addStretch(1)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addLayout(bar_row)
        layout.addWidget(self.stack, 1)

    def show_export(self):
        self.bar.setCurrentIndex(1)


class PlaceholderPage(QWidget):
    """Stand-in page. Each one gets replaced by a real page in a later step."""

    def __init__(self, title, subtitle, parent=None):
        super().__init__(parent)

        heading = QLabel(title)
        heading.setObjectName("pageTitle")
        sub = QLabel(subtitle)
        sub.setObjectName("pageSub")

        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 20, 20, 20)
        note = QLabel("This page is empty for now. We will build it in a later step.")
        note.setObjectName("placeholder")
        note.setWordWrap(True)
        card_layout.addWidget(note)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(16)
        layout.addWidget(card)
        layout.addStretch(1)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self._quitting = False  # True once you choose Quit, so closing really closes
        self._fit_to_screen()
        self.setMinimumSize(960, 600)

        root = QWidget()
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)

        row.addWidget(self._build_sidebar())

        # Sound effects, played according to the choices on the Settings page.
        self.sounds = SoundManager(self)
        self._known_alerts = None  # which alerts were active last time, so only new ones make a sound

        # Alerts are checked all the time, not only while the Alerts page is open.
        # History: connections, alerts and new devices are written to a small database on this computer.
        self.history = HistoryDB()
        self.recorder = HistoryRecorder(self.history)
        self.alert_monitor = AlertMonitor(self, self.recorder)
        # Data usage is recorded all the time too, so the Usage page has history when you open it.
        self.usage_monitor = UsageMonitor(self)
        # Packet capture keeps counting in the background too, once it has been switched on.
        self.capture_monitor = CaptureMonitor(self)
        # Network scans keep the list of devices between visits to the Network Map page.
        self.netmap_monitor = NetMapMonitor(self)
        self.netmap_monitor.history = self.history
        # Latency is measured all the time too: your router, the routers beyond it, and the internet.
        self.latency_monitor = LatencyMonitor(self.netmap_monitor, self)
        self.latency_monitor.alert_engine = self.alert_monitor.engine  # lasting slowdowns show on the Alerts page
        self.latency_monitor.history = self.history  # each minute is kept, for the 1 hour / 24 hours / 7 days views
        # Threat feeds: every live connection is checked against known-bad address lists, in the background.
        self.threat_monitor = ThreatMonitor(self.alert_monitor, self)
        self.threat_monitor.history = self.history         # saved connections are re-checked when feeds update
        self.alert_monitor.dns_names = self.threat_monitor.dns  # names from the DNS cache, for Investigate
        # Threat Center: every security alert becomes a detection to triage, kept in its own database.
        self.detection_monitor = DetectionMonitor(self.alert_monitor, self)
        self.detection_monitor.threat_monitor = self.threat_monitor  # feed hashes, History and DNS names for evidence
        self.threat_monitor.findings.connect(self._threat_findings)
        # Vulnerabilities: CISA's exploited-flaw list, EPSS and NVD, checked against the installed programs.
        self.vuln_monitor = VulnMonitor(self.alert_monitor, self)
        # Threat News: NCSC first, then CISA, vendors and news sites; stories about this PC are picked out.
        self.news_monitor = NewsMonitor(self.vuln_monitor, self)
        self.news_monitor.important.connect(self._news_popup)
        self.threat_page = None

        # The tray icon: click to open, right-click for Open / Alerts / Quit. Monitoring keeps running while hidden.
        self.tray = TrayIcon(self)
        self.notifier = AlertNotifier()  # decides when a new alert deserves a pop-up

        self.pages = QStackedWidget()
        self.alerts_page = None   # kept so a pop-up click can open the exact alert or device
        self.netmap_page = None
        for title, subtitle in SECTIONS:
            page_class = PAGES.get(title)
            if title == "Alerts":
                self.alerts_page = AlertsPage(self.alert_monitor)
                self.pages.addWidget(self.alerts_page)
            elif title == "Usage":
                self.pages.addWidget(UsagePage(self.usage_monitor))
            elif title == "Traffic":
                self.pages.addWidget(TrafficPage(self.capture_monitor, self.sounds))
            elif title == "Network Map":
                self.netmap_page = NetMapPage(self.netmap_monitor)
                self.pages.addWidget(self.netmap_page)
            elif title == "Threat Center":
                self.threat_page = ThreatCenterPage(self.detection_monitor, self.threat_monitor, self.alert_monitor,
                                                    self.vuln_monitor, self.news_monitor)
                self.pages.addWidget(self.threat_page)
            elif title == "Troubleshoot":
                self.pages.addWidget(TroubleshootPage(self.latency_monitor))
            elif title == "Latency":
                self.pages.addWidget(LatencyPage(self.latency_monitor))
            elif title in ("Network tools", "Web checks", "Wi-Fi tools"):
                self.pages.addWidget(ToolsPage(title))
            elif title == "History":
                self.pages.addWidget(HistoryPage(self.recorder))
            elif title == "Settings":
                # Export lives inside Settings now, as its second tab.
                self.pages.addWidget(SettingsHost(
                    SettingsPage(self.alert_monitor, self.sounds, self.netmap_monitor, self.recorder, self.tray),
                    ExportPage(self.alert_monitor)))
            elif page_class:
                self.pages.addWidget(page_class())
            else:
                self.pages.addWidget(PlaceholderPage(title, subtitle))
        row.addWidget(self.pages, 1)

        self.setCentralWidget(root)
        self.nav.page_changed.connect(self.pages.setCurrentIndex)
        # A copy restarted as administrator from the Traffic page opens on that page; otherwise start on Overview.
        start = 0
        if OPEN_TRAFFIC in sys.argv:
            start = [title for title, _ in SECTIONS].index("Traffic")
            sys.argv.remove(OPEN_TRAFFIC)  # used once, so a later theme restart opens normally
        self.nav.select_index(start)
        self.nav.page_changed.connect(lambda _index: self.sounds.play("click"))

        self.statusBar().showMessage("%s %s" % (APP_NAME, __version__))

        self.setWindowIcon(self.tray.normal_icon)
        self.tray.open_requested.connect(self.show_from_tray)
        self.tray.alerts_requested.connect(self.open_alerts)
        self.tray.quit_requested.connect(self.quit_app)
        self.tray.popup_clicked.connect(self._popup_clicked)
        QGuiApplication.instance().aboutToQuit.connect(self.tray.hide)

        self.alert_monitor.changed.connect(self._update_alert_badge)
        self.alert_monitor.changed.connect(self._alert_sound)
        self.alert_monitor.changed.connect(self._alert_popup)
        self.netmap_monitor.scan_completed.connect(lambda: self.sounds.play("scan_done"))
        self.netmap_monitor.devices_joined.connect(lambda _names: self.sounds.play("new_device"))
        self.netmap_monitor.devices_joined.connect(self._device_popup)
        self.netmap_monitor.changed.connect(self._update_map_badge)
        self.alert_monitor.start()

        self.usage_monitor.start()
        QGuiApplication.instance().aboutToQuit.connect(self.usage_monitor.flush)  # save before closing

        self.capture_monitor.restore()  # start counting again if it was on last time
        QGuiApplication.instance().aboutToQuit.connect(self.capture_monitor.shutdown)

        QGuiApplication.instance().aboutToQuit.connect(self.recorder.flush)  # save connection records before closing
        self.history.prune()  # forget what is older than the number of days chosen in Settings
        self.prune_timer = QTimer(self)
        self.prune_timer.timeout.connect(self.history.prune)
        self.prune_timer.start(60 * 60 * 1000)

        QTimer.singleShot(500, lambda: self.sounds.play("startup"))
        self._update_map_badge()
        self.netmap_monitor.start()  # looks for new devices in the background
        self.latency_monitor.start()  # pings your router and the internet every few seconds
        self.threat_monitor.start()   # keeps the threat feeds fresh and checks connections against them
        self.detection_monitor.changed.connect(self._update_threat_badge)
        self._update_threat_badge()

    def _update_threat_badge(self):
        """Show how many detections are New next to "Threat Center" in the sidebar."""
        fresh = self.detection_monitor.new_count
        self.nav.set_label("Threat Center", "Threat Center" if fresh == 0 else "Threat Center  (%d)" % fresh)

    def _update_map_badge(self):
        """Show the number of devices you have not marked as known next to "Network Map" in the sidebar."""
        fresh = len(self.netmap_monitor.new_devices())
        self.nav.set_label("Network Map", "Network Map" if fresh == 0 else "Network Map  (%d new)" % fresh)

    def _alert_sound(self):
        """Play a sound when a new Medium or High alert appears."""
        name, self._known_alerts = alert_sound(self._known_alerts, self.alert_monitor.engine.alerts.values())
        if name:
            self.sounds.play(name)

    # ---- Pop-up notifications ----

    def _popups_wanted(self):
        """No pop-ups while you are looking at Tracewire: the sidebar badges and sounds already tell you."""
        return not (self.isVisible() and self.isActiveWindow())

    def _alert_popup(self):
        """A pop-up when a new alert at or above the level chosen in Settings appears."""
        popup = self.notifier.check(self.alert_monitor.engine.alerts.values(), self.tray.prefs.alert_level)
        if popup and self._popups_wanted():
            self.tray.popup(popup)

    def _device_popup(self, names):
        """A pop-up when new devices join your network, if that is switched on in Settings."""
        if self.tray.prefs.devices and self._popups_wanted():
            self.tray.popup(device_popup(names, self.netmap_monitor.last_joined))

    def _threat_findings(self, alerts):
        """Findings outside the live alerts (past connections in History, lookups of known-bad domains):
        new detections, and a pop-up."""
        added = self.detection_monitor.add_findings(alerts)
        if not added or not self._popups_wanted() or self.tray.prefs.alert_level == "Off":
            return
        high = sum(1 for alert in added if alert["severity"] == "High")
        if self.tray.prefs.alert_level == "High" and not high:
            return
        titles = sorted({alert["title"] for alert in added})
        self.tray.popup({
            "title": "%d new threat finding%s" % (len(added), "" if len(added) == 1 else "s"),
            "text": "%s. Click to open the Threat Center." % "; ".join(titles[:2]),
            "warning": True, "target": "threats", "key": None})

    def _news_popup(self, stories):
        """A pop-up for important new stories: NCSC news, or about an exploited flaw on this PC or your software."""
        if not self._popups_wanted() or self.tray.prefs.alert_level == "Off":
            return
        item, reasons = stories[0]
        about_pc = any(level == "bad" for level, _text in reasons)
        self.tray.popup({
            "title": ("Threat news about this PC" if about_pc else "New from the NCSC" if item["source"] == "ncsc_news"
                      else "Threat news about your software") + ("" if len(stories) == 1 else
                                                                  " (+%d more)" % (len(stories) - 1)),
            "text": "%s. Click to read it in the Threat Center." % item["title"][:180],
            "warning": about_pc, "target": "news", "key": None})

    def _popup_clicked(self, target, key):
        """Clicking a pop-up opens Tracewire on the alert or device it was about."""
        if target == TARGET_ALERTS:
            self.open_alerts()
            if key is not None and self.alerts_page is not None:
                QTimer.singleShot(0, lambda: self.alerts_page.focus_alert(key))  # once the page is showing
        elif target in ("threats", "news"):
            self.show_from_tray()
            self.nav.select("Threat Center")
            if target == "news" and self.threat_page is not None:
                QTimer.singleShot(0, self.threat_page.show_news)
        elif target == TARGET_DEVICES:
            self.show_from_tray()
            self.nav.select("Network Map")
            if key is not None and self.netmap_page is not None:
                QTimer.singleShot(0, lambda: self.netmap_page.focus_device(key))
        else:
            self.show_from_tray()

    def _update_alert_badge(self):
        """Show the number of active alerts next to "Alerts" in the sidebar."""
        counts = self.alert_monitor.engine.active_counts()
        total = sum(counts.values())
        self.nav.set_label("Alerts", "Alerts" if total == 0 else "Alerts  (%d)" % total)
        self.tray.set_alerts(counts)

    # ---- Tray and closing ----

    def show_from_tray(self):
        """Bring the window back from the tray (or from being minimised) and put it in front."""
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()

    def open_alerts(self):
        self.show_from_tray()
        self.nav.select("Alerts")

    def quit_app(self):
        """Really quit: everything is saved on the way out (history, usage, capture) as before."""
        self._quitting = True
        QApplication.instance().quit()

    def closeEvent(self, event):
        # Only a close you did yourself (the X button, Alt+F4) goes to the tray. Closes made by the app,
        # such as Quit or the restart after applying a theme, are let through so Tracewire really exits.
        if self._quitting or not event.spontaneous():
            event.accept()
            return
        if self.tray.available and self.tray.prefs.close_to_tray:
            event.ignore()
            self.hide()
            self._tray_hint_once()
            return
        # No tray on this computer, or "Quit Tracewire" chosen in Settings: closing the window quits.
        event.accept()
        QTimer.singleShot(0, self.quit_app)

    def _tray_hint_once(self):
        """The first time the window hides to the tray, say so, so Tracewire does not seem to vanish."""
        settings = self.tray.prefs.settings
        if settings.get("tray_hint_shown", False):
            return
        self.tray.notify("%s is still running" % APP_NAME,
                         "It keeps watching in the background. Click the tray icon to open it, "
                         "or right-click it to quit. You can change this in Settings.")
        settings.set("tray_hint_shown", True)

    def _fit_to_screen(self):
        """Open at 1280x800, or smaller if the screen is smaller (taskbar excluded)."""
        area = QGuiApplication.primaryScreen().availableGeometry()
        self.resize(min(1280, int(area.width() * 0.9)), min(800, int(area.height() * 0.9)))

    def _build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(232)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(16, 20, 16, 16)
        layout.setSpacing(0)

        name = QLabel(APP_NAME)
        name.setObjectName("brandName")
        tag = QLabel("Network intelligence")
        tag.setObjectName("brandTag")
        layout.addWidget(name)
        layout.addWidget(tag)
        layout.addSpacing(22)

        # Pages grouped under a few headings (sidebar.py); the stack of pages is unchanged.
        self.nav = Sidebar([title for title, _ in SECTIONS])
        layout.addWidget(self.nav, 1)

        return sidebar
