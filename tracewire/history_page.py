"""The History page: what this computer talked to in the past, and which devices joined your network."""

from datetime import datetime

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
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

from .connections import classify_address, format_endpoint
from .history import CHECK_SECONDS, duration_text, range_start, when_text
from .services import service_name
from .table_model import RowTableModel

REFRESH_MS = 15000
RANGES = (("today", "Today"), ("7", "7 days"), ("30", "30 days"), ("all", "All"))

CONNECTION_COLUMNS = ["Last seen", "Program", "Address", "Where", "Service", "Protocol", "First seen", "Seen for"]
CONNECTION_WIDTHS = [120, 170, 220, 120, 160, 80, 120, 110]
DEVICE_COLUMNS = ["When", "Event", "Device", "Address", "MAC address"]
DEVICE_WIDTHS = [130, 90, 220, 140, 160]

EVENT_NAMES = {"joined": "Joined"}


class SearchFilter(QSortFilterProxyModel):
    """Hides rows that do not contain every word typed in the search box."""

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


def connection_rows(records, now):
    """Turn the database's connection records into table rows."""
    rows = []
    for record in records:
        address = record["address"]
        endpoint = format_endpoint(address, record["port"])
        where = classify_address(address)
        service = service_name(record["protocol"], record["port"])
        seen_for = record["samples"] * CHECK_SECONDS
        cells = [
            when_text(record["last_seen"], now), record["program"], endpoint, where, service or "-",
            record["protocol"], when_text(record["first_seen"], now), duration_text(seen_for),
        ]
        rows.append({
            "key": (record["program"], record["protocol"], address, record["port"]),
            "cells": cells,
            "sort": [record["last_seen"], record["program"].lower(), endpoint, where, service,
                     record["protocol"], record["first_seen"], seen_for],
            "search": " ".join(c for c in (record["program"], endpoint, where, service, record["protocol"]) if c).lower(),
        })
    return rows


def device_rows(events, now):
    rows = []
    for number, event in enumerate(events):
        name = event["name"] or event["ip"] or event["mac"] or "Unknown device"
        cells = [when_text(event["ts"], now), EVENT_NAMES.get(event["event"], event["event"].title()),
                 name, event["ip"] or "-", event["mac"] or "-"]
        rows.append({
            "key": (event["ts"], number),
            "cells": cells,
            "sort": [event["ts"], cells[1], name.lower(), event["ip"], event["mac"]],
            "search": " ".join(cells).lower(),
        })
    return rows


def _table(model, widths, object_name):
    proxy = SearchFilter()
    proxy.setSourceModel(model)
    table = QTableView()
    table.setObjectName(object_name)
    table.setModel(proxy)
    table.setSortingEnabled(True)
    table.setAlternatingRowColors(True)
    table.setShowGrid(False)
    table.setWordWrap(False)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(34)
    header = table.horizontalHeader()
    header.setStretchLastSection(True)
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    header.setHighlightSections(False)
    for column, width in enumerate(widths):
        table.setColumnWidth(column, width)
    table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
    return table, proxy


class HistoryPage(QWidget):
    def __init__(self, recorder, parent=None):
        super().__init__(parent)
        self.recorder = recorder
        self.db = recorder.db
        self.range_key = "7"

        heading = QLabel("History")
        heading.setObjectName("pageTitle")
        sub = QLabel("What this computer talked to, kept on this computer")
        sub.setObjectName("pageSub")
        privacy = QLabel(
            "Tracewire writes down which program connected to which address and port, and when. It never records "
            "what was inside the traffic. It stays on this computer, and old records are deleted after the number "
            "of days you choose in Settings.")
        privacy.setObjectName("pageSub")
        privacy.setWordWrap(True)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # Range buttons, search and a count
        self.range_group = QButtonGroup(self)
        self.range_buttons = {}
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        for key, text in RANGES:
            button = QPushButton(text)
            button.setObjectName("toggle")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            self.range_group.addButton(button)
            button.clicked.connect(lambda _checked=False, chosen=key: self._choose_range(chosen))
            self.range_buttons[key] = button
            toolbar.addWidget(button)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by program, address, port or service")
        self.search.setClearButtonEnabled(True)
        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.summary)

        self.connection_model = RowTableModel(CONNECTION_COLUMNS, parent=self)
        self.connection_table, self.connection_proxy = _table(self.connection_model, CONNECTION_WIDTHS, "connections")
        self.connection_table.setMinimumHeight(320)

        devices_title = QLabel("Recent device activity")
        devices_title.setObjectName("cardTitle")
        self.devices_note = QLabel("")
        self.devices_note.setObjectName("pageSub")
        self.devices_note.setWordWrap(True)
        self.device_model = RowTableModel(DEVICE_COLUMNS, parent=self)
        self.device_table, self.device_proxy = _table(self.device_model, DEVICE_WIDTHS, "connections")
        self.device_table.setMinimumHeight(200)

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 12, 0)
        body_layout.setSpacing(8)
        body_layout.addWidget(self.warning)
        body_layout.addLayout(toolbar)
        body_layout.addWidget(self.connection_table)
        body_layout.addSpacing(10)
        body_layout.addWidget(devices_title)
        body_layout.addWidget(self.devices_note)
        body_layout.addWidget(self.device_table)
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
        layout.addSpacing(4)
        layout.addWidget(privacy)
        layout.addSpacing(10)
        layout.addWidget(scroll, 1)

        self.search.textChanged.connect(self._search_changed)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self._sync_range()

    def _sync_range(self):
        for key, button in self.range_buttons.items():
            button.setChecked(key == self.range_key)

    def _choose_range(self, key):
        self.range_key = key
        self._sync_range()
        self.refresh()

    def _search_changed(self, text):
        self.connection_proxy.set_text(text)
        self.device_proxy.set_text(text)
        self._update_summary()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start(REFRESH_MS)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _update_summary(self):
        shown = self.connection_proxy.rowCount()
        total = self.connection_model.rowCount()
        text = "%d record%s" % (shown, "" if shown == 1 else "s")
        if shown != total:
            text += " of %d" % total
        self.summary.setText(text)

    def refresh(self):
        if not self.db.working:
            self.warning.setText(self.db.error or "History is not available.")
            self.warning.show()
            return
        self.warning.hide()
        self.recorder.flush()  # so the newest connections are in the list
        now = datetime.now()
        records = self.db.contacts_since(range_start(self.range_key, now.date()))
        self.connection_model.update(connection_rows(records, now))
        events = self.db.recent_device_events()
        self.device_model.update(device_rows(events, now))
        self.devices_note.setText(
            "" if events else "Nothing yet. Tracewire adds a line here whenever a device it has not seen before "
                              "joins your network.")
        self._update_summary()
