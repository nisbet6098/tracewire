"""The Threat Feeds page: which known-bad address lists Tracewire checks connections against, how fresh they are,
any live matches, a box to check one address, and the credits the feeds ask for. Matching itself runs in the
background all the time (threat_monitor.py); matches also appear as High alerts on the Alerts page."""

import html
import time

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from . import threatfeeds
from .theme import PALETTE

REFRESH_MS = 5000


def _when(moment):
    if not moment:
        return "never"
    local = time.localtime(moment)
    if time.strftime("%Y%m%d", local) == time.strftime("%Y%m%d"):
        return time.strftime("%H:%M", local)
    return time.strftime("%d %b %H:%M", local)


class ThreatsPage(QWidget):
    def __init__(self, monitor, parent=None, embedded=False):
        super().__init__(parent)
        self.monitor = monitor

        heading = QLabel("Threat Feeds")
        heading.setObjectName("pageTitle")
        sub = QLabel("Known-bad internet addresses that every connection is checked against")
        sub.setObjectName("pageSub")

        # Live matches
        matches_card, matches_layout = self._card("Live matches")
        self.matches_label = QLabel("")
        self.matches_label.setWordWrap(True)
        self.matches_label.setTextFormat(Qt.TextFormat.RichText)
        matches_layout.addWidget(self.matches_label)

        # Feeds
        feeds_card, feeds_layout = self._card("Feeds")
        feeds_layout.addWidget(self._hint(
            "Each feed is downloaded in the background and kept on this computer: Feodo Tracker every 30 minutes, "
            "URLhaus every 2 hours, ThreatFox every 3 hours (building up a rolling 7 days), Spamhaus once a day. Turning a feed off stops it being "
            "used and downloaded. ThreatFox and URLhaus need your free abuse.ch key, and their terms make them free "
            "for non-commercial use."))
        grid = QGridLayout()
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(10)
        self.feed_rows = {}
        for row, (key, feed) in enumerate(threatfeeds.FEEDS.items()):
            name = QLabel(feed["name"])
            name.setObjectName("cardTitle")
            what = self._hint(feed["what"])
            status = QLabel("")
            status.setObjectName("pageSub")
            status.setWordWrap(True)
            toggle = self._button("")
            toggle.setCheckable(True)
            toggle.toggled.connect(lambda on, chosen=key: self._toggle(chosen, on))
            text = QVBoxLayout()
            text.setSpacing(2)
            text.addWidget(name)
            text.addWidget(what)
            text.addWidget(status)
            grid.addLayout(text, row, 0)
            grid.addWidget(toggle, row, 1, Qt.AlignmentFlag.AlignTop)
            self.feed_rows[key] = (status, toggle)
        grid.setColumnStretch(0, 1)
        feeds_layout.addLayout(grid)
        self.update_button = self._button("Update now")
        self.update_button.clicked.connect(self._update_now)
        self.update_message = QLabel("")
        self.update_message.setObjectName("pageSub")
        self.update_message.setWordWrap(True)
        update_row = QHBoxLayout()
        update_row.addWidget(self.update_button)
        update_row.addWidget(self.update_message, 1)
        feeds_layout.addLayout(update_row)
        self.extra_status = QLabel("")
        self.extra_status.setObjectName("pageSub")
        self.extra_status.setWordWrap(True)
        feeds_layout.addWidget(self.extra_status)

        # Check one address
        check_card, check_layout = self._card("Check an address")
        self.check_box = QLineEdit()
        self.check_box.setPlaceholderText("An IP address or a domain, for example one from the Connections page")
        self.check_box.returnPressed.connect(self._check)
        check_button = self._button("Check")
        check_button.clicked.connect(self._check)
        check_row = QHBoxLayout()
        check_row.addWidget(self.check_box, 1)
        check_row.addWidget(check_button)
        check_layout.addLayout(check_row)
        self.check_result = QLabel("")
        self.check_result.setWordWrap(True)
        check_layout.addWidget(self.check_result)

        # abuse.ch key
        key_card, key_layout = self._card("abuse.ch Auth-Key")
        key_layout.addWidget(self._hint(
            "ThreatFox and URLhaus need a free key; Feodo Tracker works without one for now. Create it at "
            "auth.abuse.ch (sign in, Save profile, then Generate Key under Optional) and paste it here. It is kept in "
            "Tracewire's settings on this computer and only sent to abuse.ch."))
        self.key_box = QLineEdit()
        self.key_box.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_box.setPlaceholderText("Paste your abuse.ch Auth-Key")
        self.key_box.setText(monitor.auth_key)
        key_button = self._button("Save key")
        key_button.clicked.connect(self._save_key)
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_box, 1)
        key_row.addWidget(key_button)
        key_layout.addLayout(key_row)
        self.key_message = QLabel("")
        self.key_message.setObjectName("pageSub")
        key_layout.addWidget(self.key_message)

        # Credits
        self.credits = QLabel("")
        self.credits.setObjectName("pageSub")
        self.credits.setWordWrap(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        if not embedded:  # inside the Threat Center the tab already says what this is
            layout.addWidget(heading)
            layout.addWidget(sub)
            layout.addSpacing(10)
        else:
            layout.setContentsMargins(0, 12, 0, 12)
        for card in (matches_card, feeds_card, check_card, key_card):
            layout.addWidget(card)
            layout.addSpacing(10)
        layout.addWidget(self.credits)
        layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        monitor.changed.connect(self._changed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    @staticmethod
    def _card(title):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        label = QLabel(title)
        label.setObjectName("cardTitle")
        layout.addWidget(label)
        return card, layout

    @staticmethod
    def _hint(text):
        label = QLabel(text)
        label.setObjectName("pageSub")
        label.setWordWrap(True)
        return label

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start(REFRESH_MS)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _changed(self):
        if self.isVisible():
            self.refresh()

    def refresh(self):
        monitor = self.monitor
        if monitor.matches:
            items = []
            for alert in sorted(monitor.matches.values(), key=lambda a: a["title"]):
                items.append("<p style='margin:4px 0;'><b style='color:%s;'>%s</b><br>%s</p>"
                             % (PALETTE["bad"], html.escape(alert["title"]), html.escape(alert["detail"])))
            self.matches_label.setText("".join(items) + "<p style='color:%s;'>These are also on the Alerts page, where "
                                       "Investigate shows the program's details.</p>" % PALETTE["muted"])
        else:
            self.matches_label.setText("<span style='color:%s;'>No live connection matches a feed.</span>"
                                       % PALETTE["ok"])

        for row in monitor.feed_status():
            status, toggle = self.feed_rows[row["key"]]
            if not row["enabled"]:
                text, colour = "Off", "faint"
            elif row["updating"]:
                text, colour = "Updating...", "muted"
            else:
                parts = ["%d entr%s" % (row["count"], "y" if row["count"] == 1 else "ies"),
                         "updated %s" % _when(row["updated"])]
                if row["next"]:
                    parts.append("next about %s" % _when(row["next"]))
                text, colour = " - ".join(parts), "muted"
                if row.get("needs_key"):
                    text, colour = row["error"], "warn"
                elif row["error"]:
                    text += ". Last try failed: %s" % row["error"]
                    colour = "warn"
                elif not row["updated"] and not row["count"]:
                    text = "Not downloaded yet"
            status.setText(text)
            status.setStyleSheet("color: %s;" % PALETTE[colour])
            toggle.blockSignals(True)
            toggle.setChecked(row["enabled"])
            toggle.setText("On" if row["enabled"] else "Off")
            toggle.blockSignals(False)

        dns = monitor.dns
        parts = ["Names from Windows' DNS cache: %d remembered%s" % (
            dns.size, (", last read %s" % _when(dns.updated)) if dns.updated else " (not read yet)")]
        parts.append("saved History re-checked %s" % (_when(monitor.last_recheck) if monitor.last_recheck else
                                                      "after start-up and after every feed update"))
        self.extra_status.setText("; ".join(parts) + ". Past connections to listed addresses appear in Detections.")
        self.credits.setText("Credits: " + " ".join(threatfeeds.credits(monitor.store)) +
                             " Tracewire only reads these lists to warn you; it never blocks anything.")

    def _toggle(self, feed, on):
        self.monitor.set_enabled(feed, on)
        self.refresh()

    def _update_now(self):
        self.update_message.setText(self.monitor.update_now())
        self.refresh()

    def _check(self):
        text = self.check_box.text().strip()
        if not text:
            return
        import ipaddress
        try:
            ipaddress.ip_address(text)
        except ValueError:
            host = threatfeeds.host_of(text)
            if not host or "." not in host:
                self.check_result.setText("That is not an IP address or a domain.")
                self.check_result.setStyleSheet("color: %s;" % PALETTE["warn"])
                return
            text = host
        found = self.monitor.lookup(text)
        if found:
            self.check_result.setText("Listed: " + "; ".join("%s says %s is a %s" % (m["source"], text, m["label"])
                                                            for m in found) + ".")
            self.check_result.setStyleSheet("color: %s;" % PALETTE["bad"])
        else:
            self.check_result.setText("%s is not on any feed that is switched on. (Not being listed does not prove "
                                      "an address is safe.)" % text)
            self.check_result.setStyleSheet("color: %s;" % PALETTE["ok"])

    def _save_key(self):
        saved = self.monitor.set_auth_key(self.key_box.text())
        self.key_message.setText("Saved. Updating the abuse.ch feeds with it now." if saved else
                                 "The key could not be saved: %s" % self.monitor.settings.error)
        self.refresh()
