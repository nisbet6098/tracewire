"""The Traffic page: how much data each program, host and service really uses (needs packet capture).

Capture needs administrator rights. When Tracewire is not running as administrator, a "Restart as administrator"
button asks Windows (with the normal UAC prompt) to start Tracewire again with those rights, with capture on."""

import time

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .capture_monitor import SETTING_KEY as CAPTURE_SETTING
from .charts import BarList, DonutChart
from .elevation import can_restart, restart_as_admin
from .formatting import format_bytes, format_rate
from .table_model import RowTableModel
from .theme import PALETTE
from .traffic import build_traffic

REFRESH_MS = 1000
CHART_HEIGHT = 270

TRAFFIC_COLUMNS = ["Host", "Programs", "Services", "Downloaded", "Uploaded", "Total", "Packets"]
TRAFFIC_COLUMN_WIDTHS = [190, 200, 200, 110, 110, 110]


class TrafficFilter(QSortFilterProxyModel):
    """Sorts the table and hides rows that do not match the search box."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_text(self, text):
        self.words = text.lower().split()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        return all(word in row["search"] for word in self.words)


def _shorten(text, limit=15):
    """The bar chart has little room for names, so long ones are cut."""
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _rate_text(bytes_per_second):
    number, unit = format_rate(bytes_per_second)
    return "%s %s" % (number, unit)


class TrafficPage(QWidget):
    def __init__(self, monitor, sounds=None, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.sounds = sounds
        self.controller = monitor.controller
        self._last = None  # (time, downloaded, uploaded) at the previous refresh, for the speeds
        self._admin_message = ""  # why the last restart as administrator did not happen, if it did not

        heading = QLabel("Traffic")
        heading.setObjectName("pageTitle")
        sub = QLabel("How much data each program, host and service really uses")
        sub.setObjectName("pageSub")

        # The card with the on/off switch
        switch_card = QFrame()
        switch_card.setObjectName("card")
        switch_layout = QHBoxLayout(switch_card)
        switch_layout.setContentsMargins(20, 14, 20, 14)
        switch_layout.setSpacing(16)
        text_column = QVBoxLayout()
        text_column.setSpacing(6)
        explain = QLabel(
            "Counts the size of each packet going in and out, with its addresses and ports. The contents are "
            "never read or saved, and nothing leaves this computer. Needs Npcap and administrator rights. "
            "Totals start from zero each time Tracewire starts."
        )
        explain.setObjectName("pageSub")
        explain.setWordWrap(True)
        self.status = QLabel("")
        self.status.setWordWrap(True)
        text_column.addWidget(explain)
        text_column.addWidget(self.status)
        self.switch = QPushButton("Capture traffic")
        self.switch.setObjectName("toggle")
        self.switch.setCheckable(True)
        self.switch.setCursor(Qt.CursorShape.PointingHandCursor)
        self.switch.toggled.connect(self._on_toggled)
        self.reset_button = QPushButton("Reset totals")
        self.reset_button.setObjectName("toggle")
        self.reset_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_button.clicked.connect(self._reset)
        self.admin_button = QPushButton("Restart as administrator")
        self.admin_button.setObjectName("toggle")
        self.admin_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.admin_button.setToolTip("Windows asks for permission, then Tracewire starts again with administrator "
                                     "rights and capture switched on. Choosing No changes nothing.")
        self.admin_button.clicked.connect(self._restart_as_admin)
        self.admin_button.setVisible(can_restart())
        buttons = QVBoxLayout()
        buttons.setSpacing(8)
        buttons.addWidget(self.admin_button)
        buttons.addWidget(self.switch)
        buttons.addWidget(self.reset_button)
        switch_layout.addLayout(text_column, 1)
        switch_layout.addLayout(buttons)

        # Four numbers
        self.numbers = {}
        cards = QHBoxLayout()
        cards.setSpacing(16)
        for key, caption, colour in (("down_rate", "Download now", PALETTE["inbound"]),
                                     ("up_rate", "Upload now", PALETTE["outbound"]),
                                     ("down_total", "Downloaded in total", PALETTE["inbound"]),
                                     ("up_total", "Uploaded in total", PALETTE["outbound"])):
            card = QFrame()
            card.setObjectName("card")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(20, 14, 20, 14)
            card_layout.setSpacing(2)
            caption_label = QLabel(caption)
            caption_label.setObjectName("statCaption")
            value = QLabel("-")
            value.setObjectName("statValue")
            value.setStyleSheet("color: %s;" % colour)
            card_layout.addWidget(caption_label)
            card_layout.addWidget(value)
            cards.addWidget(card, 1)
            self.numbers[key] = value

        # Charts
        self.donut = DonutChart()
        self.donut.set_format(format_bytes, "captured")
        donut_card, donut_layout = self._card("Data by service")
        donut_layout.addWidget(self.donut, 1)
        self.program_bars = BarList()
        self.program_bars.set_format(format_bytes)
        program_card, program_layout = self._card("Top programs")
        program_layout.addWidget(self.program_bars)
        program_layout.addStretch(1)
        donut_card.setMinimumHeight(CHART_HEIGHT)
        program_card.setMinimumHeight(CHART_HEIGHT)
        chart_row = QHBoxLayout()
        chart_row.setSpacing(16)
        chart_row.addWidget(donut_card, 3)
        chart_row.addWidget(program_card, 2)

        # Search and table
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by address, program or service")
        self.search.setClearButtonEnabled(True)
        self.model = RowTableModel(TRAFFIC_COLUMNS, parent=self)
        self.proxy = TrafficFilter(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.setMinimumHeight(240)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(TRAFFIC_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(5, Qt.SortOrder.DescendingOrder)  # biggest users of data first

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")
        self.summary.setWordWrap(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(10)
        layout.addWidget(switch_card)
        layout.addSpacing(10)
        layout.addLayout(cards)
        layout.addSpacing(10)
        layout.addLayout(chart_row)
        layout.addSpacing(10)
        layout.addWidget(self.search)
        layout.addSpacing(8)
        layout.addWidget(self.table, 1)
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.search.textChanged.connect(self.proxy.set_text)

        # The page only refreshes while it is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    @staticmethod
    def _card(title):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(6)
        title_label = QLabel(title)
        title_label.setObjectName("cardTitle")
        layout.addWidget(title_label)
        return card, layout

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start(REFRESH_MS)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _on_toggled(self, checked):
        self._admin_message = ""
        if checked:
            started = self.monitor.start()
            if started and self.sounds:
                self.sounds.play("switch_on")
        else:
            self.monitor.stop()
            if self.sounds:
                self.sounds.play("switch_off")
        self._last = None
        self.refresh()

    def _restart_as_admin(self):
        """Start an administrator copy of Tracewire with capture on, then close this one."""
        settings = self.monitor.settings
        was_on = bool(settings.get(CAPTURE_SETTING, False))
        settings.set(CAPTURE_SETTING, True)  # the new copy starts capturing as soon as it opens
        self.admin_button.setEnabled(False)
        started, message = restart_as_admin()
        self.status.setText(message)
        self.status.setStyleSheet("color: %s;" % (PALETTE["ok"] if started else PALETTE["warn"]))
        if not started:
            settings.set(CAPTURE_SETTING, was_on)  # put the choice back as it was
            self.admin_button.setEnabled(True)
            self._admin_message = message
            return
        # The new copy is on its way, so close this one properly (history and usage are saved on the way out).
        window = self.window()
        quit_app = getattr(window, "quit_app", None) or QApplication.instance().quit
        QTimer.singleShot(300, quit_app)

    def _reset(self):
        self.controller.stats.clear()
        self._last = None
        self.refresh()

    def _status_text(self):
        """Returns (text, colour) describing what capture is doing right now."""
        controller = self.controller
        needs_admin = can_restart() and "administrator" in controller.problem()
        if controller.state == "failed":
            if needs_admin:
                return ("Capture was on last time, but it needs administrator rights: press Restart as "
                        "administrator and choose Yes in the Windows prompt."), PALETTE["warn"]
            return controller.error, PALETTE["warn"]
        if controller.running:
            packets = controller.stats.snapshot()[1]["packets"]
            text = "Capturing on %s. %d packets counted so far." % (controller.interface, packets)
            if packets == 0 and controller.seconds_running() > 10:
                text += " Nothing has been seen yet. Use the internet for a moment; if it stays at 0, the wrong adapter may be selected."
            return text, PALETTE["ok"]
        problem = controller.problem()
        if self._admin_message:
            return self._admin_message, PALETTE["warn"]
        if needs_admin:
            return ("Capture is off. It needs administrator rights: press Restart as administrator and choose Yes "
                    "in the Windows prompt."), PALETTE["muted"]
        if problem:
            return "Capture is off. " + problem, PALETTE["muted"]
        return "Capture is off. Press the button to start counting.", PALETTE["muted"]

    def refresh(self):
        controller = self.controller

        # The switch follows what the engine is really doing (it can fail, or have started at launch).
        wanted = controller.running
        if self.switch.isChecked() != wanted:
            self.switch.blockSignals(True)
            self.switch.setChecked(wanted)
            self.switch.blockSignals(False)

        text, colour = self._status_text()
        self.status.setText(text)
        self.status.setStyleSheet("color: %s;" % colour)

        flows, totals = controller.stats.snapshot()
        data = build_traffic(flows, totals)

        now = time.monotonic()
        if self._last is not None and now > self._last[0]:
            elapsed = now - self._last[0]
            down_rate = max(0, totals["down"] - self._last[1]) / elapsed
            up_rate = max(0, totals["up"] - self._last[2]) / elapsed
            self.numbers["down_rate"].setText(_rate_text(down_rate))
            self.numbers["up_rate"].setText(_rate_text(up_rate))
        elif not controller.running:
            self.numbers["down_rate"].setText("-")
            self.numbers["up_rate"].setText("-")
        self._last = (now, totals["down"], totals["up"])
        self.numbers["down_total"].setText(format_bytes(totals["down"]))
        self.numbers["up_total"].setText(format_bytes(totals["up"]))

        self.donut.set_items(data["services"])
        self.program_bars.set_items([(_shorten(name), amount, PALETTE["accent"]) for name, amount in data["programs"]])
        self.model.update(data["rows"])

        if totals["packets"]:
            self.summary.setText("%d host%s so far, %d packets counted. Programs show as Unknown when a "
                                 "connection finished too quickly to be matched." % (
                                     data["hosts"], "" if data["hosts"] == 1 else "s", totals["packets"]))
        else:
            self.summary.setText("Nothing counted yet.")
