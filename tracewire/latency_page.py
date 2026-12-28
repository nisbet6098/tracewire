"""The Latency page: how quickly your router, the routers beyond it and the internet answer, and where a slowdown
starts. The measuring runs all the time in the background (latency_monitor.py); this page only shows it.

The range buttons switch the graph and table between the live last 10 minutes and the last hour, 24 hours or 7 days
from saved minutes. The verdict at the top always describes the last minute."""

import html
import time

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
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

from .latency import INTERVAL_SECONDS, RANGES
from .latency_chart import LatencyChart, colour_for
from .table_model import RowTableModel
from .theme import PALETTE

REFRESH_MS = 1000
HISTORY_REFRESH_SECONDS = 30   # longer ranges are read from the database this often while shown
RANGE_TITLES = {"live": "Last 10 minutes", "hour": "Last hour", "day": "Last 24 hours", "week": "Last 7 days"}
COLUMNS = ["Target", "Address", "Now", "Average", "Best", "Worst", "Jitter", "Lost"]
COLUMN_WIDTHS = [230, 150, 90, 90, 80, 80, 80]
STATE_TINTS = {"ok": "ok", "missed": "warn", "problem": "bad", "waiting": "muted"}
LEVEL_COLOURS = {"ok": "ok", "note": "inbound", "warn": "warn", "bad": "bad", "waiting": "muted"}


class LatencyPage(QWidget):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.range_key = "live"
        self._history = None        # (loaded at, view) for the longer ranges

        heading = QLabel("Latency")
        heading.setObjectName("pageTitle")
        sub = QLabel("How quickly your router, the routers beyond it and the internet answer")
        sub.setObjectName("pageSub")

        # Verdict
        verdict_card, verdict_layout = self._card(None)
        self.verdict_title = QLabel("")
        self.verdict_title.setObjectName("cardTitle")
        self.verdict_title.setWordWrap(True)
        self.verdict_detail = QLabel("")
        self.verdict_detail.setObjectName("pageSub")
        self.verdict_detail.setWordWrap(True)
        verdict_layout.addWidget(self.verdict_title)
        verdict_layout.addWidget(self.verdict_detail)

        # Graph
        chart_card, chart_layout = self._card(None)
        self.chart_title = QLabel(RANGE_TITLES["live"])
        self.chart_title.setObjectName("cardTitle")
        title_row = QHBoxLayout()
        title_row.addWidget(self.chart_title)
        title_row.addStretch(1)
        self.range_buttons = {}
        for key, text, _seconds in RANGES:
            button = self._button(text)
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, chosen=key: self._set_range(chosen))
            self.range_buttons[key] = button
            title_row.addWidget(button)
        chart_layout.addLayout(title_row)
        self.chart_note = QLabel("")
        self.chart_note.setObjectName("pageSub")
        self.chart_note.setWordWrap(True)
        self.legend = QLabel("")
        self.legend.setWordWrap(True)
        self.legend.setTextFormat(Qt.TextFormat.RichText)
        self.chart = LatencyChart()
        chart_layout.addWidget(self.legend)
        chart_layout.addWidget(self.chart_note)
        chart_layout.addWidget(self.chart, 1)
        chart_card.setMinimumHeight(300)

        # Controls
        self.address_box = QLineEdit()
        self.address_box.setPlaceholderText("Add your own target: an address or name, e.g. 192.0.2.10 or server.local")
        self.label_box = QLineEdit()
        self.label_box.setPlaceholderText("Name (optional)")
        self.label_box.setMaximumWidth(220)
        self.add_button = self._button("Add")
        self.remove_button = self._button("Remove selected")
        self.remove_button.setToolTip("Removes one of your own targets. The built-in ones always stay.")
        self.pause_button = self._button("")
        self.pause_button.setCheckable(True)
        controls = QHBoxLayout()
        controls.setSpacing(10)
        controls.addWidget(self.address_box, 1)
        controls.addWidget(self.label_box)
        controls.addWidget(self.add_button)
        controls.addWidget(self.remove_button)
        controls.addWidget(self.pause_button)
        self.message = QLabel("")
        self.message.setObjectName("pageSub")
        self.message.setWordWrap(True)

        # Table
        self.model = RowTableModel(COLUMNS, tint_column=2, tint_field="state", tints=STATE_TINTS, parent=self)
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
        self.table.setMinimumHeight(260)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)  # nearest first

        note = QLabel(
            "One small ping (32 bytes) goes to each target every %d seconds; the table covers the last 10 minutes. "
            "Jitter is how much the time changes from one ping to the next (high jitter makes calls and games choppy). "
            "Some routers answer pings slowly or not at all on purpose: that only matters if everything after them is "
            "slow too, and the verdict above takes that into account. Your own targets are measured but left out of "
            "the verdict. Each minute is saved on this computer for up to 30 days (less if your History setting is "
            "shorter) for the longer ranges; Delete all history in Settings removes it." % INTERVAL_SECONDS)
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(10)
        layout.addWidget(verdict_card)
        layout.addSpacing(10)
        layout.addWidget(chart_card)
        layout.addSpacing(10)
        layout.addLayout(controls)
        layout.addWidget(self.message)
        layout.addSpacing(6)
        layout.addWidget(self.table, 1)
        layout.addSpacing(6)
        layout.addWidget(note)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(body)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.add_button.clicked.connect(self._add)
        self.address_box.returnPressed.connect(self._add)
        self.label_box.returnPressed.connect(self._add)
        self.remove_button.clicked.connect(self._remove)
        self.pause_button.toggled.connect(self._pause)
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._sync_buttons())
        monitor.changed.connect(self._changed)

        # The page only refreshes while it is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self._sync_buttons()

    @staticmethod
    def _card(title):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(6)
        if title:
            title_label = QLabel(title)
            title_label.setObjectName("cardTitle")
            layout.addWidget(title_label)
        return card, layout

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

    # ---- showing ----

    def refresh(self):
        monitor = self.monitor
        tracker = monitor.tracker
        now = time.time()

        level, title, detail = monitor.verdict(now)
        if level in ("warn", "bad") and monitor.alarm.alert is not None:
            detail += " This is on the Alerts page too."
        if monitor.error:
            detail = (detail + " " + monitor.error).strip()
        self.verdict_title.setText(title)
        self.verdict_title.setStyleSheet("color: %s;" % PALETTE[LEVEL_COLOURS.get(level, "muted")])
        self.verdict_detail.setText(detail)

        history = self._history_view(now)
        series, legend = [], []
        for position, target in enumerate(tracker.targets):
            colour = colour_for(position)
            if history is None:
                series.append((colour, tracker.series(target["key"])))
            else:
                lines, losses, _rows, _bucket = history
                series.append((colour, lines.get(target["key"], []), losses.get(target["key"], [])))
            name = html.escape(target["label"]).replace(" ", "&nbsp;")  # each item stays on one line
            legend.append("<span style='color:%s;'>&#9632;</span>&nbsp;%s" % (colour, name))
        legend.append("<span style='color:%s;'>|</span>&nbsp;no&nbsp;reply" % PALETTE["bad"])
        self.legend.setText(" &nbsp;&nbsp; ".join(legend))
        seconds = dict((key, secs) for key, _text, secs in RANGES)[self.range_key]
        if history is None:
            self.chart.set_series(series, now)
            self.model.update(tracker.rows(now))
            self.chart_note.setText("")
        else:
            bucket = history[3]
            self.chart.set_series(series, now, seconds, gap=bucket * 60 * 2.5)
            self.model.update(history[2])
            self.chart_note.setText(
                "Each point is the typical time for %s; red marks are where pings were lost. The table covers the "
                "whole range (Now stays live). Gaps are times Tracewire was closed or paused."
                % ("one minute" if bucket == 1 else "%d minutes" % bucket))
        self.chart_note.setVisible(bool(self.chart_note.text()))
        self.chart_title.setText(RANGE_TITLES[self.range_key])
        for key, button in self.range_buttons.items():
            button.setChecked(key == self.range_key)
        self.pause_button.blockSignals(True)
        self.pause_button.setChecked(monitor.paused)
        self.pause_button.setText("Resume" if monitor.paused else "Pause")
        self.pause_button.blockSignals(False)
        self._sync_buttons()

    def _set_range(self, key):
        self.range_key = key
        self._history = None
        self.refresh()

    def _history_view(self, now):
        """The saved-minutes view for a longer range, read again every HISTORY_REFRESH_SECONDS. None when live."""
        if self.range_key == "live":
            return None
        if self._history is None or now - self._history[0] >= HISTORY_REFRESH_SECONDS:
            seconds = dict((key, secs) for key, _text, secs in RANGES)[self.range_key]
            self._history = (now, self.monitor.history_view(seconds))
        return self._history[1]

    def _selected_key(self):
        index = self.table.currentIndex()
        if not index.isValid():
            return None
        return self.model.row_at(self.proxy.mapToSource(index).row())["key"]

    def _sync_buttons(self):
        key = self._selected_key()
        self.remove_button.setEnabled(key is not None and self.monitor.is_custom(key))

    # ---- your own targets ----

    def _add(self):
        added, message = self.monitor.add_custom(self.address_box.text(), self.label_box.text())
        self.message.setText(message)
        self.message.setStyleSheet("color: %s;" % PALETTE["ok" if added else "warn"])
        if added:
            self.address_box.clear()
            self.label_box.clear()
        self.refresh()

    def _remove(self):
        key = self._selected_key()
        if key is not None and self.monitor.remove_custom(key):
            self.message.setText("Removed %s." % key)
            self.message.setStyleSheet("color: %s;" % PALETTE["muted"])
        self.refresh()

    def _pause(self, paused):
        self.monitor.set_paused(paused)
        self.refresh()
