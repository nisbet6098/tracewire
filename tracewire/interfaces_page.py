"""The Interfaces page: one card per network adapter, with live speeds."""

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from .formatting import format_bytes, format_rate
from .interfaces import InterfaceSampler
from .sparkline import Sparkline
from .theme import PALETTE


class InterfaceCard(QFrame):
    """Everything about one network adapter."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self._connected = None

        # Title row: name, kind of adapter, connection status
        self.name_label = QLabel("")
        self.name_label.setObjectName("cardTitle")
        self.kind_label = QLabel("")
        self.kind_label.setObjectName("kindBadge")
        self.status_label = QLabel("")

        title_row = QHBoxLayout()
        title_row.setSpacing(10)
        title_row.addWidget(self.name_label)
        title_row.addWidget(self.kind_label)
        title_row.addStretch(1)
        title_row.addWidget(self.status_label)

        # Details grid: address, MAC, speed, MTU, then IPv6 underneath
        self.details = {}
        grid = QGridLayout()
        grid.setHorizontalSpacing(28)
        grid.setVerticalSpacing(2)
        for column, (key, caption) in enumerate(
            [("ipv4", "IP address"), ("mac", "MAC address"), ("speed", "Link speed"), ("mtu", "MTU")]
        ):
            caption_label = QLabel(caption)
            caption_label.setObjectName("statCaption")
            value_label = QLabel("-")
            value_label.setObjectName("detailValue")
            grid.addWidget(caption_label, 0, column)
            grid.addWidget(value_label, 1, column)
            self.details[key] = value_label

        self.ipv6_caption = QLabel("IPv6 address")
        self.ipv6_caption.setObjectName("statCaption")
        self.ipv6_value = QLabel("-")
        self.ipv6_value.setObjectName("detailValue")
        grid.addWidget(self.ipv6_caption, 2, 0, 1, 4)
        grid.addWidget(self.ipv6_value, 3, 0, 1, 4)
        grid.setRowMinimumHeight(2, 20)

        details_box = QVBoxLayout()
        details_box.addLayout(grid)
        details_box.addStretch(1)

        self.sparkline = Sparkline()

        body = QHBoxLayout()
        body.setSpacing(24)
        body.addLayout(details_box, 3)
        body.addWidget(self.sparkline, 2)

        # Live numbers
        down_box, self.down_value = self._metric("Download", "rateDown")
        up_box, self.up_value = self._metric("Upload", "rateUp")
        received_box, self.received_value = self._metric("Received this session", "detailValue")
        sent_box, self.sent_value = self._metric("Sent this session", "detailValue")

        metrics = QHBoxLayout()
        metrics.setSpacing(32)
        for box in (down_box, up_box, received_box, sent_box):
            metrics.addLayout(box)
        metrics.addStretch(1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(12)
        layout.addLayout(title_row)
        layout.addLayout(body)
        layout.addLayout(metrics)

    @staticmethod
    def _metric(caption, value_name):
        caption_label = QLabel(caption)
        caption_label.setObjectName("statCaption")
        value_label = QLabel("0")
        value_label.setObjectName(value_name)
        box = QVBoxLayout()
        box.setSpacing(0)
        box.addWidget(caption_label)
        box.addWidget(value_label)
        return box, value_label

    def update_data(self, info):
        self.name_label.setText(info["name"])
        self.kind_label.setText(info["kind"])

        if info["up"] != self._connected:
            self._connected = info["up"]
            color = PALETTE["ok"] if info["up"] else PALETTE["faint"]
            self.status_label.setText("\u25CF Connected" if info["up"] else "\u25CF Not connected")
            self.status_label.setStyleSheet("color: %s;" % color)

        self.details["ipv4"].setText(", ".join(info["ipv4"]) if info["ipv4"] else "-")
        self.details["mac"].setText(info["mac"] or "-")
        self.details["speed"].setText("%d Mbps" % info["speed"] if info["speed"] else "-")
        self.details["mtu"].setText(str(info["mtu"]) if info["mtu"] else "-")

        has_ipv6 = bool(info["ipv6"])
        self.ipv6_caption.setVisible(has_ipv6)
        self.ipv6_value.setVisible(has_ipv6)
        if has_ipv6:
            text = ", ".join(info["ipv6"][:2])
            if len(info["ipv6"]) > 2:
                text += " +%d more" % (len(info["ipv6"]) - 2)
            self.ipv6_value.setText(text)

        self.down_value.setText("%s %s" % format_rate(info["rate_down"]))
        self.up_value.setText("%s %s" % format_rate(info["rate_up"]))
        self.received_value.setText(format_bytes(info["total_down"]))
        self.sent_value.setText(format_bytes(info["total_up"]))
        self.sparkline.set_data(info["history_down"], info["history_up"])


class InterfacesPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.sampler = InterfaceSampler()
        self._adapters = self.sampler.sample()
        self._cards = {}   # adapter name -> card
        self._order = []   # adapter names in the order the cards are shown

        heading = QLabel("Interfaces")
        heading.setObjectName("pageTitle")
        sub = QLabel("Wi-Fi, Ethernet and other network adapters")
        sub.setObjectName("pageSub")

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")
        self.all_button = QPushButton("Show all adapters")
        self.all_button.setObjectName("toggle")
        self.all_button.setCheckable(True)
        self.all_button.setCursor(Qt.CursorShape.PointingHandCursor)

        toolbar = QHBoxLayout()
        toolbar.addWidget(self.summary)
        toolbar.addStretch(1)
        toolbar.addWidget(self.all_button)

        self.empty_label = QLabel(
            "No connected adapters found. Turn on \"Show all adapters\" to see every adapter, including disconnected ones."
        )
        self.empty_label.setObjectName("pageSub")
        self.empty_label.setWordWrap(True)
        self.empty_label.hide()

        # The cards sit in a scrolling list. The trailing stretch keeps them at the top.
        self.list_layout = QVBoxLayout()
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(12)
        self.list_layout.addStretch(1)

        body = QWidget()
        body.setLayout(self.list_layout)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        # QScrollArea paints a solid background behind its content unless told not to (after setWidget).
        body.setAutoFillBackground(False)
        scroll.viewport().setAutoFillBackground(False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(16)
        layout.addLayout(toolbar)
        layout.addSpacing(8)
        layout.addWidget(self.empty_label)
        layout.addWidget(scroll, 1)

        self.all_button.toggled.connect(self._on_toggle)

        # Speeds are measured all the time so the mini charts never have gaps,
        # but the cards are only redrawn while this page is on screen.
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(1000)

    def showEvent(self, event):
        super().showEvent(event)
        self._render()

    def tick(self):
        self._adapters = self.sampler.sample()
        if self.isVisible():
            self._render()

    def _on_toggle(self, *_):
        self._render()

    def _render(self):
        show_all = self.all_button.isChecked()
        shown = [adapter for adapter in self._adapters if show_all or adapter["active"]]

        self._sync_cards([adapter["name"] for adapter in shown])
        for adapter in shown:
            self._cards[adapter["name"]].update_data(adapter)

        hidden = len(self._adapters) - len(shown)
        text = "%d adapter%s shown" % (len(shown), "" if len(shown) == 1 else "s")
        if hidden > 0:
            text += ", %d hidden (not connected)" % hidden
        self.summary.setText(text)
        self.empty_label.setVisible(not shown)

    def _sync_cards(self, names):
        """Make the list of cards match `names`, in that order, keeping existing cards."""
        if names == self._order:
            return
        for name in [name for name in self._cards if name not in names]:
            card = self._cards.pop(name)
            self.list_layout.removeWidget(card)
            card.deleteLater()
        for name in names:
            if name not in self._cards:
                self._cards[name] = InterfaceCard()
        for card in self._cards.values():
            self.list_layout.removeWidget(card)
        for position, name in enumerate(names):
            self.list_layout.insertWidget(position, self._cards[name])
        self._order = list(names)