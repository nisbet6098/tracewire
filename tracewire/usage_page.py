"""The Usage page: how much data this computer has downloaded and uploaded over time."""

import sqlite3
from datetime import datetime

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .formatting import format_bytes
from .table_model import RowTableModel
from .theme import PALETTE
from .usage import RANGES, adapter_rows, build_report, range_start
from .usage_chart import UsageChart

REFRESH_MS = 10_000

ADAPTER_COLUMNS = ["Adapter", "Type", "Downloaded", "Uploaded", "Total", "In totals"]
ADAPTER_COLUMN_WIDTHS = [260, 110, 130, 130, 130]


class UsagePage(QWidget):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.range_key = RANGES[0][0]

        heading = QLabel("Usage")
        heading.setObjectName("pageTitle")
        sub = QLabel("How much data this computer has downloaded and uploaded over time")
        sub.setObjectName("pageSub")
        note = QLabel(
            "Tracewire records usage only while it is running, so keep it open (or minimised) to build up history. "
            "Totals count Wi-Fi and Ethernet. VPN and virtual adapters are left out so the same data is not counted twice."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Range buttons and the delete button
        self.range_buttons = {}
        group = QButtonGroup(self)
        group.setExclusive(True)
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        for key, text in RANGES:
            button = QPushButton(text)
            button.setObjectName("toggle")
            button.setCheckable(True)
            button.setChecked(key == self.range_key)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, k=key: self._set_range(k))
            group.addButton(button)
            toolbar.addWidget(button)
            self.range_buttons[key] = button
        toolbar.addStretch(1)
        self.since_label = QLabel("")
        self.since_label.setObjectName("pageSub")
        toolbar.addWidget(self.since_label)
        delete_button = QPushButton("Delete usage history")
        delete_button.setObjectName("toggle")
        delete_button.setCursor(Qt.CursorShape.PointingHandCursor)
        delete_button.clicked.connect(self._delete_history)
        toolbar.addWidget(delete_button)

        # Summary cards
        self.down_value = self._value_label("statValue", PALETTE["inbound"])
        self.up_value = self._value_label("statValue", PALETTE["outbound"])
        self.total_value = self._value_label("statValue")
        self.busiest_value = self._value_label("detailValue")
        cards = QHBoxLayout()
        cards.setSpacing(16)
        for caption, value in (("Downloaded", self.down_value), ("Uploaded", self.up_value),
                               ("Total", self.total_value), ("Busiest period", self.busiest_value)):
            cards.addWidget(self._card(caption, value), 1)

        # Chart card
        self.chart = UsageChart()
        chart_card = QFrame()
        chart_card.setObjectName("card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(20, 14, 20, 14)
        chart_layout.setSpacing(6)
        chart_title = QLabel("Data used")
        chart_title.setObjectName("cardTitle")
        legend = QLabel('<span style="color:%s">&#9632;</span> Downloaded &nbsp;&nbsp; '
                        '<span style="color:%s">&#9632;</span> Uploaded' % (PALETTE["inbound"], PALETTE["outbound"]))
        legend.setObjectName("pageSub")
        title_row = QHBoxLayout()
        title_row.addWidget(chart_title, 1)
        title_row.addWidget(legend)
        chart_layout.addLayout(title_row)
        chart_layout.addWidget(self.chart, 1)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # Per-adapter table
        self.model = RowTableModel(ADAPTER_COLUMNS, parent=self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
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
        self.table.setMinimumHeight(110)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(ADAPTER_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(4, Qt.SortOrder.DescendingOrder)  # biggest users first

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(10)
        layout.addLayout(toolbar)
        layout.addSpacing(8)
        layout.addLayout(cards)
        layout.addSpacing(10)
        layout.addWidget(chart_card, 3)
        layout.addWidget(self.warning)
        layout.addSpacing(10)
        layout.addWidget(self.table, 2)

        # The page only refreshes while it is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    @staticmethod
    def _value_label(object_name, color=None):
        label = QLabel("-")
        label.setObjectName(object_name)
        label.setWordWrap(True)
        if color:
            label.setStyleSheet("color: %s;" % color)
        return label

    @staticmethod
    def _card(caption, value):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 12, 20, 12)
        layout.setSpacing(2)
        caption_label = QLabel(caption)
        caption_label.setObjectName("statCaption")
        layout.addWidget(caption_label)
        layout.addWidget(value)
        return card

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start(REFRESH_MS)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _set_range(self, key):
        self.range_key = key
        self.refresh()

    def refresh(self):
        if self.monitor.store is None:
            self.warning.setText(self.monitor.error)
            self.warning.show()
            return
        self.monitor.flush()  # include everything recorded up to this moment
        now = datetime.now()
        try:
            rows = self.monitor.store.rows_since(range_start(self.range_key, now).timestamp())
            first = self.monitor.store.first_slot()
        except sqlite3.Error as error:
            self.warning.setText("Usage history could not be read: %s" % error)
            self.warning.show()
            return
        if self.monitor.error:
            self.warning.setText(self.monitor.error)
            self.warning.show()
        else:
            self.warning.hide()

        report = build_report(rows, self.range_key, now)
        self.down_value.setText(format_bytes(report["down"]))
        self.up_value.setText(format_bytes(report["up"]))
        self.total_value.setText(format_bytes(report["total"]))
        if report["busiest"]:
            self.busiest_value.setText("%s (%s)" % (report["busiest"][0], format_bytes(report["busiest"][1])))
        else:
            self.busiest_value.setText("-")
        self.chart.set_slots(report["slots"])
        self.model.update(adapter_rows(report["adapters"]))
        if first is None:
            self.since_label.setText("Nothing recorded yet.")
        else:
            self.since_label.setText("Recording since %s" % datetime.fromtimestamp(first).strftime("%d %b %Y, %H:%M"))

    def _delete_history(self):
        answer = QMessageBox.question(
            self, "Delete usage history",
            "This permanently deletes all saved usage data. Tracewire will start recording again from now.\n\nContinue?",
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.monitor.clear()
            self.refresh()