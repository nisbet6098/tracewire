"""The Settings page: colour themes, sound effects, network scanning, tray and notifications, and your own rules
for alerts."""

import sys
import threading

from PySide6.QtCore import QProcess, QRect, Qt, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from . import APP_NAME, PUBLISHER, __version__
from . import autostart
from .autostart import MINIMIZED, RESTARTED
from .alert_rules import BURST_CHOICES, DEFAULT_BURST
from .history import RETENTION_CHOICES
from .netmap_monitor import SCAN_CHOICES
from .notifications import ALERT_LEVEL_CHOICES, test_popup
from .settings import Settings, data_folder
from .sounds import CATEGORIES
from .theme import ACCENTS, CURRENT_ACCENT, CURRENT_THEME, PALETTE, THEME_LABELS, THEME_ORDER, THEMES

TILE_COLUMNS = 3

LEVEL_CHOICES = (("Low", "Show everything"), ("Medium", "Medium and High only"), ("High", "High only"))

# Buttons, text boxes and lists on this page that the main stylesheet does not cover
_PAGE_STYLE = """
QListWidget#ruleList {
    background: %(panel_alt)s;
    border: 1px solid %(line)s;
    border-radius: 8px;
    outline: none;
    padding: 4px;
}
QListWidget#ruleList::item {
    padding: 6px 8px;
    border-radius: 6px;
}
QListWidget#ruleList::item:selected {
    background: %(line)s;
    color: %(text)s;
}
QSlider#volume::groove:horizontal {
    height: 6px;
    background: %(line)s;
    border-radius: 3px;
}
QSlider#volume::sub-page:horizontal {
    background: %(accent)s;
    border-radius: 3px;
}
QSlider#volume::handle:horizontal {
    background: %(text)s;
    width: 16px;
    height: 16px;
    margin: -5px 0;
    border-radius: 8px;
}
QSlider#volume:disabled::sub-page:horizontal {
    background: %(faint)s;
}
QLabel#aboutVersion {
    color: %(accent)s;
    font-size: 18px;
    font-weight: 600;
}
""" % PALETTE

# The sounds you can try from the Sound card: (sound name, button text)
TEST_SOUNDS = (
    ("click", "Click"),
    ("switch_on", "Switch on"),
    ("switch_off", "Switch off"),
    ("scan_done", "Scan finished"),
    ("startup", "Start-up"),
    ("new_device", "New device"),
    ("alert_medium", "Medium alert"),
    ("alert_high", "High alert"),
)


class ThemeTile(QFrame):
    """A small picture of one theme. Click it to choose that theme."""

    chosen = Signal(str)

    def __init__(self, name, parent=None):
        super().__init__(parent)
        self.name = name
        self.selected = False
        self.setMinimumSize(210, 132)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_selected(self, selected):
        self.selected = selected
        self.update()

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.chosen.emit(self.name)

    def paintEvent(self, event):
        colours = THEMES[self.name]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        outline = QPen(QColor(colours["accent"] if self.selected else colours["line"]))
        outline.setWidth(3 if self.selected else 1)
        painter.setPen(outline)
        painter.setBrush(QColor(colours["bg"]))
        painter.drawRoundedRect(self.rect().adjusted(2, 2, -2, -2), 10, 10)

        # A tiny picture of the app: sidebar, a card, two traffic bars and an accent dot.
        left, top = 14, 14
        width = self.width() - 28
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(colours["rail"]))
        painter.drawRoundedRect(left, top, 26, 52, 5, 5)
        painter.setBrush(QColor(colours["panel"]))
        painter.drawRoundedRect(left + 32, top, width - 32, 52, 5, 5)
        painter.setBrush(QColor(colours["inbound"]))
        painter.drawRoundedRect(left + 42, top + 11, int((width - 52) * 0.7), 8, 3, 3)
        painter.setBrush(QColor(colours["outbound"]))
        painter.drawRoundedRect(left + 42, top + 25, int((width - 52) * 0.45), 8, 3, 3)
        painter.setBrush(QColor(colours["accent"]))
        painter.drawEllipse(left + 42, top + 39, 8, 8)

        label, note = THEME_LABELS[self.name]
        bold = QFont(self.font())
        bold.setBold(True)
        painter.setFont(bold)
        painter.setPen(QColor(colours["text"]))
        painter.drawText(QRect(left, top + 60, width, 22), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, label)
        small = QFont(self.font())
        small.setPointSize(max(7, small.pointSize() - 1))
        painter.setFont(small)
        painter.setPen(QColor(colours["muted"]))
        painter.drawText(QRect(left, top + 82, width, 20), Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter, note)


ABOUT_SECTIONS = (
    ("In version 1",
     "Live traffic, connections, usage and history; the network map, hosts, locations, interfaces and protocols; "
     "latency, speed tests and troubleshooting; alerts with your own rules; the Threat Center (overview, "
     "detections, cases with reports, intel lookups, threat feeds, vulnerabilities and UK-first threat news); "
     "and the Tools consoles (network tools, web checks, Wi-Fi tools)."),
    ("Coming in version 2",
     "The whole home network, not just this computer: devices, flows and alerts read from ntopng (fed by a "
     "mirror port on the switch), checked by the Threat Center."),
    ("Where the data comes from",
     "Threat feeds: abuse.ch (Feodo Tracker, ThreatFox, URLhaus) and Spamhaus DROP. Vulnerabilities: CISA's Known "
     "Exploited Vulnerabilities catalog, EPSS scores from FIRST, and the NVD. This product uses the NVD API but is "
     "not endorsed or certified by the NVD. News: NCSC, CISA, Microsoft and other publishers' own feeds, linked "
     "to their sites. Locations: ipwho.is. Speed tests: Cloudflare. Live capture uses Npcap (npcap.com), "
     "installed separately."),
    ("Your privacy",
     "Everything Tracewire records stays on this computer, in the data folder above."),
    ("What Tracewire contacts",
     "All the time: pings to 1.1.1.1 (Cloudflare), 8.8.8.8 (Google), your router, nearby routers and any targets you "
     "add. Every few minutes, unless you turn it off: a scan of your own network and a short trace towards 1.1.1.1. "
     "On a schedule, unless you turn them off: the threat feeds, vulnerability lists and news feeds above. "
     "On some pages: your DNS server is asked for the names of addresses you connect to (Hosts and Export), and the "
     "NVD for details of flaws you select. Only if you turn Locations on: ipwho.is, which receives those addresses. "
     "Only when you ask: speed tests, the address you give a tool, Reverse DNS in Intel lookup, and Troubleshoot, "
     "which checks Google, Cloudflare, Microsoft's connection test and any site you type."),
)


class SettingsPage(QWidget):
    autostart_done = Signal(bool, str)      # (done, message) from the thread that changes the start-up task

    def __init__(self, monitor, sounds, netmap, recorder, tray=None, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.sounds = sounds
        self.netmap = netmap
        self.recorder = recorder
        self.tray = tray  # the tray icon; its prefs hold the close-to-tray and pop-up choices
        self.history = recorder.db
        self._delete_armed = False
        self.rules = monitor.rules
        self.settings = Settings()
        self.theme = CURRENT_THEME      # what is chosen on screen
        self.accent = CURRENT_ACCENT

        heading = QLabel("Settings")
        heading.setObjectName("pageTitle")
        sub = QLabel("Make Tracewire look and behave the way you like")
        sub.setObjectName("pageSub")

        # ---- Appearance card ----
        appearance, appearance_layout = self._card("Theme")
        hint = QLabel("Pick a theme and an accent colour, then press Apply. Tracewire restarts to repaint every page.")
        hint.setObjectName("pageSub")
        hint.setWordWrap(True)
        appearance_layout.addWidget(hint)

        grid = QGridLayout()
        grid.setSpacing(12)
        self.tiles = {}
        for index, name in enumerate(THEME_ORDER):
            tile = ThemeTile(name)
            tile.chosen.connect(self._choose_theme)
            self.tiles[name] = tile
            grid.addWidget(tile, index // TILE_COLUMNS, index % TILE_COLUMNS)
        for column in range(TILE_COLUMNS):
            grid.setColumnStretch(column, 1)
        appearance_layout.addLayout(grid)

        accent_title = QLabel("Accent colour")
        accent_title.setObjectName("cardTitle")
        appearance_layout.addSpacing(8)
        appearance_layout.addWidget(accent_title)
        accent_row = QHBoxLayout()
        accent_row.setSpacing(10)
        self.accent_group = QButtonGroup(self)
        self.accent_buttons = {}
        for name, colour in ACCENTS.items():
            button = QPushButton("Theme default" if not colour else "")
            button.setCheckable(True)
            button.setToolTip(name)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            if colour:
                button.setFixedSize(30, 30)
                button.setStyleSheet(
                    "QPushButton { background: %s; border: 2px solid transparent; border-radius: 15px; }"
                    "QPushButton:checked { border: 2px solid %s; }" % (colour, PALETTE["text"])
                )
            else:
                button.setObjectName("toggle")
            self.accent_group.addButton(button)
            self.accent_buttons[name] = button
            button.clicked.connect(lambda _checked=False, accent=name: self._choose_accent(accent))
            accent_row.addWidget(button)
        accent_row.addStretch(1)
        appearance_layout.addLayout(accent_row)

        self.apply_button = QPushButton("Apply and restart")
        self.apply_button.setObjectName("toggle")
        self.apply_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apply_button.clicked.connect(self._apply)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.status.setWordWrap(True)
        apply_row = QHBoxLayout()
        apply_row.addWidget(self.apply_button)
        apply_row.addWidget(self.status, 1)
        appearance_layout.addSpacing(10)
        appearance_layout.addLayout(apply_row)

        # ---- Sound card ----
        sound, sound_layout = self._card("Sound")
        sound_layout.addWidget(self._hint(
            "Short sound effects for clicks, switches, finished scans and alerts. Tracewire makes them itself, "
            "so nothing is downloaded. Changes apply straight away."))
        self.sound_problem = QLabel(sounds.error)
        self.sound_problem.setObjectName("warning")
        self.sound_problem.setWordWrap(True)
        self.sound_problem.setVisible(bool(sounds.error))
        sound_layout.addWidget(self.sound_problem)

        self.sound_master = self._plain_button("")
        self.sound_master.setCheckable(True)
        self.sound_master.toggled.connect(self._set_sound_enabled)
        master_row = QHBoxLayout()
        master_row.addWidget(self.sound_master)
        master_row.addStretch(1)
        sound_layout.addLayout(master_row)

        sound_layout.addWidget(self._subtitle("Volume"))
        self.volume_slider = QSlider(Qt.Orientation.Horizontal)
        self.volume_slider.setObjectName("volume")
        self.volume_slider.setRange(0, 100)
        self.volume_slider.setValue(sounds.prefs.volume)
        self.volume_label = QLabel("%d%%" % sounds.prefs.volume)
        self.volume_label.setMinimumWidth(44)
        self.volume_slider.valueChanged.connect(self._volume_changed)
        self.volume_slider.sliderReleased.connect(self._volume_released)
        volume_row = QHBoxLayout()
        volume_row.setSpacing(12)
        volume_row.addWidget(self.volume_slider, 1)
        volume_row.addWidget(self.volume_label)
        sound_layout.addLayout(volume_row)

        sound_layout.addSpacing(4)
        sound_layout.addWidget(self._subtitle("Which sounds"))
        self.sound_categories = {}
        for category, text in CATEGORIES.items():
            button = self._plain_button(text)
            button.setCheckable(True)
            button.toggled.connect(lambda checked, chosen=category: self._set_sound_category(chosen, checked))
            self.sound_categories[category] = button
            row = QHBoxLayout()
            row.addWidget(button)
            row.addStretch(1)
            sound_layout.addLayout(row)

        sound_layout.addSpacing(4)
        sound_layout.addWidget(self._subtitle("Try them"))
        try_grid = QGridLayout()
        try_grid.setSpacing(10)
        self.try_buttons = []
        for index, (name, text) in enumerate(TEST_SOUNDS):
            button = self._plain_button(text)
            button.clicked.connect(lambda _checked=False, chosen=name: self.sounds.play(chosen, test=True))
            self.try_buttons.append(button)
            try_grid.addWidget(button, index // 4, index % 4)
        for column in range(4):
            try_grid.setColumnStretch(column, 1)
        sound_layout.addLayout(try_grid)
        self._sync_sound()

        # ---- Network scanning card ----
        scanning, scanning_layout = self._card("Network scanning")
        scanning_layout.addWidget(self._hint(
            "Tracewire looks for devices on your network in the background, so it can warn you when a new one "
            "joins (with a sound, if event sounds are on). A scan checks every address on your network once, "
            "which is a small amount of traffic. Phones that are asleep can be missed by a scan."))
        self.scan_group = QButtonGroup(self)
        self.scan_buttons = {}
        scan_row = QHBoxLayout()
        scan_row.setSpacing(10)
        for minutes in SCAN_CHOICES:
            if minutes == 0:
                text = "Off"
            else:
                text = "Every %d minutes%s" % (minutes, " (default)" if minutes == 5 else "")
            button = self._choice_button(text, self.scan_group)
            button.clicked.connect(lambda _checked=False, chosen=minutes: self._set_scan_minutes(chosen))
            self.scan_buttons[minutes] = button
            scan_row.addWidget(button)
        scan_row.addStretch(1)
        scanning_layout.addLayout(scan_row)
        self.scan_status = QLabel("")
        self.scan_status.setObjectName("warning")
        self.scan_status.setWordWrap(True)
        scanning_layout.addWidget(self.scan_status)
        self._sync_scanning()

        # ---- Tray and notifications card ----
        tray_card, tray_layout = self._card("Tray and notifications")
        tray_layout.addWidget(self._hint(
            "Tracewire can keep watching from the system tray (by the clock) when you close its window, and pop up "
            "a Windows notification when something new needs a look. Clicking a notification opens the page it is "
            "about. Nothing is ever blocked or changed for you. Changes apply straight away."))
        self.tray_problem = QLabel("")
        self.tray_problem.setObjectName("warning")
        self.tray_problem.setWordWrap(True)
        tray_layout.addWidget(self.tray_problem)

        tray_layout.addWidget(self._subtitle("When you close the window"))
        self.close_group = QButtonGroup(self)
        self.close_buttons = {}
        close_row = QHBoxLayout()
        close_row.setSpacing(10)
        for to_tray, text in ((True, "Keep running in the tray (default)"), (False, "Quit Tracewire")):
            button = self._choice_button(text, self.close_group)
            button.clicked.connect(lambda _checked=False, chosen=to_tray: self._set_close_to_tray(chosen))
            self.close_buttons[to_tray] = button
            close_row.addWidget(button)
        close_row.addStretch(1)
        tray_layout.addLayout(close_row)

        tray_layout.addSpacing(4)
        tray_layout.addWidget(self._subtitle("Start with Windows"))
        tray_layout.addWidget(self._hint(
            "Tracewire starts in the tray when you sign in, already running as administrator so live capture "
            "works with no prompt (it uses a Windows Task Scheduler task). Windows asks for permission when you "
            "change this."))
        self.autostart_button = self._plain_button("")
        self.autostart_button.setCheckable(True)
        self.autostart_button.clicked.connect(self._set_autostart)
        autostart_row = QHBoxLayout()
        autostart_row.addWidget(self.autostart_button)
        autostart_row.addStretch(1)
        tray_layout.addLayout(autostart_row)
        self.autostart_status = QLabel("")
        self.autostart_status.setObjectName("pageSub")
        self.autostart_status.setWordWrap(True)
        tray_layout.addWidget(self.autostart_status)
        self.autostart_done.connect(self._autostart_finished)
        self._sync_autostart(autostart.is_enabled())

        tray_layout.addSpacing(4)
        tray_layout.addWidget(self._subtitle("Pop-ups for new alerts"))
        tray_layout.addWidget(self._hint(
            "Only alerts that appear while Tracewire is running, and not while you are looking at its window. "
            "Trusted programs and ignored alerts never pop up. The same alert does not pop up again for 10 minutes."))
        self.popup_group = QButtonGroup(self)
        self.popup_buttons = {}
        popup_row = QHBoxLayout()
        popup_row.setSpacing(10)
        for level, text in ALERT_LEVEL_CHOICES:
            button = self._choice_button(text, self.popup_group)
            button.clicked.connect(lambda _checked=False, chosen=level: self._set_popup_level(chosen))
            self.popup_buttons[level] = button
            popup_row.addWidget(button)
        popup_row.addStretch(1)
        tray_layout.addLayout(popup_row)

        tray_layout.addSpacing(4)
        tray_layout.addWidget(self._subtitle("Pop-ups for new devices"))
        self.device_popup_button = self._plain_button("")
        self.device_popup_button.setCheckable(True)
        self.device_popup_button.toggled.connect(self._set_device_popups)
        self.test_popup_button = self._plain_button("Show a test notification")
        self.test_popup_button.clicked.connect(self._test_popup)
        device_row = QHBoxLayout()
        device_row.setSpacing(10)
        device_row.addWidget(self.device_popup_button)
        device_row.addWidget(self.test_popup_button)
        device_row.addStretch(1)
        tray_layout.addLayout(device_row)
        tray_layout.addWidget(self._hint(
            "Not seeing pop-ups? Windows hides them while Do not disturb (Focus) is on, and they can be turned off "
            "per app in Windows Settings > System > Notifications."))
        self.tray_status = QLabel("")
        self.tray_status.setObjectName("warning")
        self.tray_status.setWordWrap(True)
        tray_layout.addWidget(self.tray_status)
        self._sync_tray()

        # ---- Alerts card ----
        alerts, alerts_layout = self._card("Alerts")
        alerts_layout.addWidget(self._hint("Choose what Tracewire alerts you about. Changes apply straight away."))

        alerts_layout.addWidget(self._subtitle("Which alerts to show"))
        self.level_group = QButtonGroup(self)
        self.level_buttons = {}
        level_row = QHBoxLayout()
        level_row.setSpacing(10)
        for level, text in LEVEL_CHOICES:
            button = self._choice_button(text, self.level_group)
            button.clicked.connect(lambda _checked=False, chosen=level: self._set_level(chosen))
            self.level_buttons[level] = button
            level_row.addWidget(button)
        level_row.addStretch(1)
        alerts_layout.addLayout(level_row)

        alerts_layout.addSpacing(6)
        alerts_layout.addWidget(self._subtitle("\"Many connections at once\" alert"))
        alerts_layout.addWidget(self._hint("Warn when one program is connected to at least this many different internet hosts."))
        self.burst_group = QButtonGroup(self)
        self.burst_buttons = {}
        burst_row = QHBoxLayout()
        burst_row.setSpacing(10)
        for count in BURST_CHOICES:
            button = self._choice_button("%d hosts%s" % (count, " (default)" if count == DEFAULT_BURST else ""), self.burst_group)
            button.clicked.connect(lambda _checked=False, chosen=count: self._set_burst(chosen))
            self.burst_buttons[count] = button
            burst_row.addWidget(button)
        burst_row.addStretch(1)
        alerts_layout.addLayout(burst_row)

        alerts_layout.addSpacing(6)
        alerts_layout.addWidget(self._subtitle("Trusted programs"))
        alerts_layout.addWidget(self._hint("Every alert about these programs is hidden. Use the exact name shown in Alerts, such as chrome.exe."))
        self.trust_input = QLineEdit()
        self.trust_input.setPlaceholderText("Program name")
        self.trust_input.returnPressed.connect(self._add_trusted)
        add_button = self._plain_button("Add")
        add_button.clicked.connect(self._add_trusted)
        add_row = QHBoxLayout()
        add_row.setSpacing(10)
        add_row.addWidget(self.trust_input, 1)
        add_row.addWidget(add_button)
        alerts_layout.addLayout(add_row)
        self.trust_empty = self._hint("No trusted programs yet.")
        self.trust_list = self._rule_list()
        remove_trusted = self._plain_button("Remove selected")
        remove_trusted.clicked.connect(self._remove_trusted)
        alerts_layout.addWidget(self.trust_empty)
        alerts_layout.addWidget(self.trust_list)
        alerts_layout.addWidget(remove_trusted, 0, Qt.AlignmentFlag.AlignLeft)

        alerts_layout.addSpacing(6)
        alerts_layout.addWidget(self._subtitle("Ignored alerts"))
        alerts_layout.addWidget(self._hint("Alerts you chose to ignore on the Alerts page. Remove one to see it again."))
        self.ignored_empty = self._hint("Nothing ignored yet.")
        self.ignored_list = self._rule_list()
        remove_ignored = self._plain_button("Stop ignoring selected")
        remove_ignored.clicked.connect(self._remove_ignored)
        alerts_layout.addWidget(self.ignored_empty)
        alerts_layout.addWidget(self.ignored_list)
        alerts_layout.addWidget(remove_ignored, 0, Qt.AlignmentFlag.AlignLeft)

        self.rules_status = QLabel("")
        self.rules_status.setObjectName("warning")
        self.rules_status.setWordWrap(True)
        alerts_layout.addWidget(self.rules_status)

        # ---- History card ----
        history, history_layout = self._card("History")
        history_layout.addWidget(self._hint(
            "Tracewire remembers which programs connected where, the alerts it raised and the devices that joined "
            "your network, so you can look back later. It never records what was inside the traffic. "
            "Everything stays on this computer."))
        history_layout.addWidget(self._subtitle("Keep history for"))
        self.history_group = QButtonGroup(self)
        self.history_buttons = {}
        history_row = QHBoxLayout()
        history_row.setSpacing(10)
        for days in RETENTION_CHOICES:
            text = "%d days%s" % (days, " (default)" if days == 30 else "") if days < 365 else "1 year"
            button = self._choice_button(text, self.history_group)
            button.clicked.connect(lambda _checked=False, chosen=days: self._set_history_days(chosen))
            self.history_buttons[days] = button
            history_row.addWidget(button)
        history_row.addStretch(1)
        history_layout.addLayout(history_row)
        self.history_counts = QLabel("")
        self.history_counts.setObjectName("pageSub")
        self.history_counts.setWordWrap(True)
        history_layout.addWidget(self.history_counts)
        self.delete_button = self._plain_button("Delete all history")
        self.delete_button.clicked.connect(self._delete_history)
        delete_row = QHBoxLayout()
        delete_row.addWidget(self.delete_button)
        delete_row.addStretch(1)
        history_layout.addLayout(delete_row)
        self.history_status = QLabel("")
        self.history_status.setObjectName("warning")
        self.history_status.setWordWrap(True)
        history_layout.addWidget(self.history_status)
        self._sync_history()

        # ---- Your data card ----
        data, data_layout = self._card("Your data")
        folder_text = QLabel("Tracewire keeps its settings, usage history, speed test results and saved locations "
                             "on this computer only, in:")
        folder_text.setObjectName("pageSub")
        folder_text.setWordWrap(True)
        self.folder_label = QLabel(str(data_folder()))
        self.folder_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.folder_label.setWordWrap(True)
        open_button = QPushButton("Open data folder")
        open_button.setObjectName("toggle")
        open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        open_button.clicked.connect(self._open_folder)
        data_layout.addWidget(folder_text)
        data_layout.addWidget(self.folder_label)
        data_layout.addSpacing(6)
        open_row = QHBoxLayout()
        open_row.addWidget(open_button)
        open_row.addStretch(1)
        data_layout.addLayout(open_row)

        # ---- About card ----
        about, about_layout = self._card("About")
        about_text = QLabel("%s %s" % (APP_NAME, __version__))
        about_text.setObjectName("aboutVersion")
        about_layout.addWidget(about_text)
        about_layout.addWidget(self._hint("By %s. A network monitor and mini SOC for this computer: it watches, explains "
                                          "and warns, and never blocks, quarantines or changes anything for you."
                                          % PUBLISHER))
        for section_title, section_text in ABOUT_SECTIONS:
            about_layout.addSpacing(4)
            about_layout.addWidget(self._subtitle(section_title))
            about_layout.addWidget(self._hint(section_text))

        # Everything sits in a scroll area, so small windows can still reach every card.
        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 12, 0)
        body_layout.setSpacing(14)
        body_layout.addWidget(appearance)
        body_layout.addWidget(sound)
        body_layout.addWidget(scanning)
        body_layout.addWidget(tray_card)
        body_layout.addWidget(alerts)
        body_layout.addWidget(history)
        body_layout.addWidget(data)
        body_layout.addWidget(about)
        body_layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(12)
        layout.addWidget(scroll, 1)

        self.setStyleSheet(_PAGE_STYLE)
        self._sync()
        self._reload_rules()

    @staticmethod
    def _hint(text):
        label = QLabel(text)
        label.setObjectName("pageSub")
        label.setWordWrap(True)
        return label

    @staticmethod
    def _subtitle(text):
        label = QLabel(text)
        label.setObjectName("cardTitle")
        return label

    @staticmethod
    def _plain_button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def _choice_button(self, text, group):
        """A button that stays pressed, where only one in its group can be pressed."""
        button = self._plain_button(text)
        button.setCheckable(True)
        group.addButton(button)
        return button

    @staticmethod
    def _rule_list():
        rule_list = QListWidget()
        rule_list.setObjectName("ruleList")
        rule_list.setMinimumHeight(70)
        rule_list.setMaximumHeight(140)
        return rule_list

    @staticmethod
    def _card(title):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        title_label = QLabel(title)
        title_label.setObjectName("cardTitle")
        layout.addWidget(title_label)
        return card, layout

    # ---- tray and notifications ----

    def _sync_tray(self):
        """Show the saved tray and pop-up choices. Without a tray, the card explains and greys out."""
        if self.tray is None:
            for button in (*self.close_buttons.values(), *self.popup_buttons.values(),
                           self.device_popup_button, self.test_popup_button):
                button.setEnabled(False)
            self.tray_problem.setText("The tray is not connected to this page.")
            return
        prefs = self.tray.prefs
        for to_tray, button in self.close_buttons.items():
            button.setChecked(to_tray == prefs.close_to_tray)
        for level, button in self.popup_buttons.items():
            button.setChecked(level == prefs.alert_level)
        self.device_popup_button.blockSignals(True)
        self.device_popup_button.setChecked(prefs.devices)
        self.device_popup_button.setText("New device pop-ups: On" if prefs.devices else "New device pop-ups: Off")
        self.device_popup_button.blockSignals(False)
        if not self.tray.available:
            self.tray_problem.setText("Windows did not offer a system tray, so closing the window quits Tracewire "
                                      "and pop-ups cannot be shown.")
            for button in (*self.close_buttons.values(), *self.popup_buttons.values(),
                           self.device_popup_button, self.test_popup_button):
                button.setEnabled(False)
        else:
            self.tray_problem.setText("")
        self.tray_problem.setVisible(bool(self.tray_problem.text()))

    def _tray_saved(self, saved):
        self.tray_status.setText("" if saved else "That choice could not be saved: %s" % self.tray.prefs.error)
        self._sync_tray()

    def _set_close_to_tray(self, to_tray):
        self._tray_saved(self.tray.prefs.set_close_to_tray(to_tray))

    def _set_popup_level(self, level):
        self._tray_saved(self.tray.prefs.set_alert_level(level))

    def _set_device_popups(self, on):
        self._tray_saved(self.tray.prefs.set_devices(on))

    # ---- start with Windows ----

    def _sync_autostart(self, on):
        exe = autostart.installed_exe()
        self.autostart_button.setChecked(bool(on))
        self.autostart_button.setText("Start with Windows: On" if on else "Start with Windows: Off")
        if sys.platform != "win32":
            self.autostart_button.setEnabled(False)
            self.autostart_status.setText("Only on Windows.")
        elif not exe:
            # Running from source: it can be turned off here, but only the installed Tracewire.exe can turn it on.
            self.autostart_button.setEnabled(bool(on))
            self.autostart_status.setText("Available in the installed Tracewire (Tracewire.exe).")
        else:
            self.autostart_button.setEnabled(True)
            self.autostart_status.setText("")

    def _set_autostart(self, on):
        self.autostart_button.setEnabled(False)
        self.autostart_status.setText("Waiting for Windows (look for its permission prompt)...")

        def work():
            try:
                done, message = autostart.set_enabled(on)
            except Exception as problem:     # never let this take the page down
                done, message = False, "Windows could not change it: %s" % problem
            self.autostart_done.emit(done, message)

        threading.Thread(target=work, daemon=True).start()

    def _autostart_finished(self, _done, message):
        self._sync_autostart(autostart.is_enabled())
        self.autostart_status.setText(message)

    def _test_popup(self):
        shown = self.tray.popup(test_popup())
        self.tray_status.setText("" if shown else "The notification could not be shown because the tray icon is not visible.")

    # ---- history ----

    def _sync_history(self):
        for days, button in self.history_buttons.items():
            button.setChecked(days == self.history.retention_days)
        if not self.history.working:
            self.history_counts.setText(self.history.error or "History is not available.")
            return
        counts = self.history.counts()
        size = self.history.size_bytes() / 1024
        size_text = "%.0f KB" % size if size < 1024 else "%.1f MB" % (size / 1024)
        self.history_counts.setText("Stored now: %d connection records, %d alerts, %d device events (%s)." % (
            counts["contacts"], counts["alerts"], counts["devices"], size_text))
        self.delete_button.setText("Click again to delete everything" if self._delete_armed else "Delete all history")

    def _set_history_days(self, days):
        saved = self.history.set_retention_days(days)
        self._delete_armed = False
        if saved:
            self.history.prune()
            self.history_status.setText("")
        else:
            self.history_status.setText("That choice could not be saved: %s" % self.history.settings.error)
        self._sync_history()

    def _delete_history(self):
        if not self._delete_armed:  # the first click only asks; the second one deletes
            self._delete_armed = True
            self.history_status.setText("This deletes all saved connection records, past alerts and device events. "
                                        "Click the button again to confirm, or choose a time above to cancel.")
            self._sync_history()
            return
        self._delete_armed = False
        self.recorder.clear_all()
        self.monitor.clear_history()
        self.history_status.setText("All history was deleted.")
        self._sync_history()

    # ---- network scanning ----

    def _sync_scanning(self):
        for minutes, button in self.scan_buttons.items():
            button.setChecked(minutes == self.netmap.scan_minutes)

    def _set_scan_minutes(self, minutes):
        saved = self.netmap.set_scan_minutes(minutes)
        self.scan_status.setText("" if saved else "That choice could not be saved: %s" % self.netmap.settings.error)
        self._sync_scanning()

    # ---- sound ----

    def _sync_sound(self):
        """Show the saved sound choices, and grey out what cannot be used."""
        prefs = self.sounds.prefs
        on = prefs.enabled
        usable = on and self.sounds.available
        for widget in (self.sound_master, self.volume_slider, *self.sound_categories.values()):
            widget.blockSignals(True)
        self.sound_master.setChecked(on)
        self.sound_master.setText("Sound effects: On" if on else "Sound effects: Off")
        for category, button in self.sound_categories.items():
            button.setChecked(prefs.category_on(category))
            button.setEnabled(on)
        self.volume_slider.setEnabled(on)
        for widget in (self.sound_master, self.volume_slider, *self.sound_categories.values()):
            widget.blockSignals(False)
        for button in self.try_buttons:
            button.setEnabled(usable)
        self.sound_problem.setText(prefs.error or self.sounds.error)
        self.sound_problem.setVisible(bool(prefs.error or self.sounds.error))

    def _set_sound_enabled(self, enabled):
        self.sounds.prefs.set_enabled(enabled)
        self._sync_sound()
        if enabled:
            self.sounds.play("switch_on", test=True)

    def _set_sound_category(self, category, enabled):
        self.sounds.prefs.set_category(category, enabled)
        self._sync_sound()

    def _volume_changed(self, value):
        self.volume_label.setText("%d%%" % value)
        # While you drag, only remember the value. It is saved when you let go.
        self.sounds.prefs.set_volume(value, save=not self.volume_slider.isSliderDown())

    def _volume_released(self):
        self.sounds.prefs.set_volume(self.volume_slider.value())
        self._sync_sound()
        self.sounds.play("click", test=True)

    # ---- alert rules ----

    def showEvent(self, event):
        super().showEvent(event)
        self._delete_armed = False
        self._sync_history()
        self._reload_rules()  # ignoring or trusting on the Alerts page changes these lists

    def _reload_rules(self):
        rules = self.rules
        for level, button in self.level_buttons.items():
            button.setChecked(level == rules.min_severity)
        for count, button in self.burst_buttons.items():
            button.setChecked(count == rules.burst_hosts)
        self.trust_list.clear()
        for name in rules.trusted:
            self.trust_list.addItem(name)
        self.ignored_list.clear()
        for index, entry in enumerate(rules.ignored):
            item = QListWidgetItem(entry["label"])
            item.setData(Qt.ItemDataRole.UserRole, index)
            self.ignored_list.addItem(item)
        self.trust_empty.setVisible(not rules.trusted)
        self.trust_list.setVisible(bool(rules.trusted))
        self.ignored_empty.setVisible(not rules.ignored)
        self.ignored_list.setVisible(bool(rules.ignored))

    def _rules_changed(self):
        """Tell the alert checker, and show a warning if the change could not be saved."""
        self.rules_status.setText(self.rules.error)
        self.monitor.rules_changed()
        self._reload_rules()

    def _set_level(self, level):
        self.rules.set_min_severity(level)
        self._rules_changed()

    def _set_burst(self, count):
        self.rules.set_burst_hosts(count)
        self._rules_changed()

    def _add_trusted(self):
        name = self.trust_input.text().strip()
        if not self.rules.can_trust(name):
            return
        self.rules.trust(name)
        self.trust_input.clear()
        self._rules_changed()

    def _remove_trusted(self):
        item = self.trust_list.currentItem()
        if item is not None:
            self.rules.untrust(item.text())
            self._rules_changed()

    def _remove_ignored(self):
        item = self.ignored_list.currentItem()
        if item is not None:
            self.rules.unignore(item.data(Qt.ItemDataRole.UserRole))
            self._rules_changed()

    def _choose_theme(self, name):
        self.theme = name
        self._sync()

    def _choose_accent(self, name):
        self.accent = "" if name == "Theme default" else name
        self._sync()

    def _sync(self):
        """Show what is chosen, and enable Apply only when it differs from what is in use."""
        for name, tile in self.tiles.items():
            tile.set_selected(name == self.theme)
        for name, button in self.accent_buttons.items():
            button.setChecked((name == "Theme default" and not self.accent) or name == self.accent)
        changed = self.theme != CURRENT_THEME or self.accent != CURRENT_ACCENT
        self.apply_button.setEnabled(changed)
        self.status.setText("" if changed else "This is the look in use now.")

    def _apply(self):
        saved = self.settings.set("theme", self.theme)
        saved = self.settings.set("accent", self.accent) and saved
        if not saved:
            self.status.setText("The choice could not be saved, so nothing was changed: %s" % self.settings.error)
            return
        app = QApplication.instance()
        program = sys.executable
        arguments = list(sys.argv[1:] if getattr(sys, "frozen", False) else sys.argv)
        arguments = [argument for argument in arguments if argument not in (RESTARTED, MINIMIZED)] + [RESTARTED]
        # Start the new copy only once this one has finished saving and closing.
        app.aboutToQuit.connect(lambda: QProcess.startDetached(program, arguments))
        app.quit()

    def _open_folder(self):
        folder = data_folder()
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            self.status.setText("The folder could not be opened: %s" % error)
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
