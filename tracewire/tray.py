"""The Tracewire icon in the Windows system tray (bottom right, by the clock), and its pop-up notifications.

Closing the window hides Tracewire to the tray instead of quitting (you can change that in Settings), so alerts,
usage, capture and network scans keep running in the background. Click the icon to open the window again;
right-click it for the menu, which is the only place to quit. The icon is the green Tracewire logo, drawn in code,
with a red dot while alerts are active. Clicking a pop-up opens Tracewire on the alert or device it is about.
"""

from PySide6.QtCore import QObject, QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QMenu, QSystemTrayIcon

from . import APP_NAME
from .notifications import NotifyPrefs
from .theme import PALETTE

ICON_SIZE = 64
POPUP_MS = 8000  # how long a pop-up asks Windows to show it (Windows may keep it in the Action Center)


def tray_summary(counts):
    """The text shown when you hover over the tray icon. counts: {"High": n, "Medium": n, "Low": n}.
    No Qt in here, so it can be tested on its own."""
    total = sum(counts.values())
    if total == 0:
        return "%s - watching, no active alerts" % APP_NAME
    parts = ["%d %s" % (counts[level], level) for level in ("High", "Medium", "Low") if counts.get(level)]
    word = "alert" if total == 1 else "alerts"
    return "%s - %d active %s (%s)" % (APP_NAME, total, word, ", ".join(parts))


def alerts_menu_text(total):
    """The wording of the Alerts entry in the tray menu."""
    return "Open Alerts" if total == 0 else "Open Alerts  (%d active)" % total


ICON_GREEN = "#39ff88"      # the Tracewire logo is always green, whatever the theme
ICON_DARK = "#07100b"


def draw_icon(alert=False, size=ICON_SIZE):
    """Tracewire's logo (the same drawing as assets/tracewire.ico): a dark rounded square with a green border and a
    pulse on a wire, a dot at each end. alert=True adds a red dot in the corner."""
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    scale = size / 256.0
    painter.scale(scale, scale)

    green = QColor(ICON_GREEN)
    painter.setPen(QPen(green, 12))
    painter.setBrush(QColor(ICON_DARK))
    painter.drawRoundedRect(QRectF(10, 10, 236, 236), 52, 52)

    path = QPainterPath(QPointF(38, 142))
    for x, y in ((86, 142), (108, 70), (140, 190), (162, 112), (218, 112)):
        path.lineTo(QPointF(x, y))
    pen = QPen(green, 20)
    pen.setCapStyle(Qt.RoundCap)
    pen.setJoinStyle(Qt.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.NoBrush)
    painter.drawPath(path)
    painter.setPen(Qt.NoPen)
    painter.setBrush(green)
    painter.drawEllipse(QPointF(38, 142), 14, 14)
    painter.drawEllipse(QPointF(218, 112), 14, 14)

    if alert:
        painter.setPen(QPen(QColor(ICON_DARK), 10))
        painter.setBrush(QColor(PALETTE["bad"]))
        painter.drawEllipse(QRectF(150, 2, 104, 104))

    painter.end()
    return QIcon(pixmap)


class TrayIcon(QObject):
    open_requested = Signal()  # open the main window
    alerts_requested = Signal()  # open the main window on the Alerts page
    quit_requested = Signal()  # really quit Tracewire
    popup_clicked = Signal(str, object)  # a pop-up was clicked: its target ("alerts", "devices" or "") and key

    def __init__(self, parent=None):
        super().__init__(parent)
        self.prefs = NotifyPrefs()  # close-to-tray and pop-up choices, shared with the Settings page
        self.available = QSystemTrayIcon.isSystemTrayAvailable()
        self.normal_icon = draw_icon(False)
        self.alert_icon = draw_icon(True)
        self._showing_alert = False
        self._last_target = ""  # what the most recent pop-up was about, for when it is clicked
        self._last_key = None

        self.icon = QSystemTrayIcon(self.normal_icon, self)
        self.icon.setToolTip(tray_summary({}))
        self.icon.activated.connect(self._activated)
        self.icon.messageClicked.connect(lambda: self.popup_clicked.emit(self._last_target, self._last_key))

        self.menu = QMenu()  # kept on self: a menu with no owner would be thrown away by Python
        open_action = QAction("Open %s" % APP_NAME, self.menu)
        open_action.triggered.connect(lambda _checked=False: self.open_requested.emit())
        self.alerts_action = QAction(alerts_menu_text(0), self.menu)
        self.alerts_action.triggered.connect(lambda _checked=False: self.alerts_requested.emit())
        quit_action = QAction("Quit %s" % APP_NAME, self.menu)
        quit_action.triggered.connect(lambda _checked=False: self.quit_requested.emit())
        self.menu.addAction(open_action)
        self.menu.addAction(self.alerts_action)
        self.menu.addSeparator()
        self.menu.addAction(quit_action)
        self.icon.setContextMenu(self.menu)

        if self.available:
            self.icon.show()

    def set_alerts(self, counts):
        """Update the hover text, the menu and the red dot from {"High": n, "Medium": n, "Low": n}."""
        total = sum(counts.values())
        self.icon.setToolTip(tray_summary(counts))
        self.alerts_action.setText(alerts_menu_text(total))
        alert = total > 0
        if alert != self._showing_alert:  # only repaint the icon when it actually changes
            self._showing_alert = alert
            self.icon.setIcon(self.alert_icon if alert else self.normal_icon)

    def notify(self, title, text, warning=False, target="", key=None):
        """A Windows notification from the tray icon. Returns False if it could not be shown (no tray).
        target and key say what a click on it should open (see notifications.py)."""
        if not (self.available and self.icon.isVisible()):
            return False
        self._last_target = target
        self._last_key = key
        kind = QSystemTrayIcon.Warning if warning else QSystemTrayIcon.Information
        self.icon.showMessage(title, text, kind, POPUP_MS)
        return True

    def popup(self, popup):
        """Show a pop-up dict made by notifications.py ({"title", "text", "warning", "target", "key"})."""
        if not popup:
            return False
        return self.notify(popup["title"], popup["text"], popup.get("warning", False), popup.get("target", ""),
                           popup.get("key"))

    def hide(self):
        """Remove the icon straight away when quitting, so Windows does not leave a ghost icon behind."""
        self.icon.hide()

    def _activated(self, reason):
        # A left click or double click opens the window. Right-click shows the menu on its own.
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self.open_requested.emit()
