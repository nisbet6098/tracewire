"""The Speed Test page: measures download, upload and latency, and keeps a history of results."""

import threading

from PySide6.QtCore import QSortFilterProxyModel, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .formatting import format_rate
from .sparkline import Sparkline
from .speedtest import (
    SpeedTestCancelled,
    SpeedTestError,
    clear_history,
    history_rows,
    load_history,
    run_test,
    save_result,
)
from .table_model import RowTableModel
from .theme import PALETTE

HISTORY_COLUMNS = ["Time", "Download", "Upload", "Ping", "Jitter", "Server"]
HISTORY_COLUMN_WIDTHS = [150, 130, 130, 90, 90]

_START_BUTTON_STYLE = (
    "QPushButton { background: %(accent)s; color: %(bg)s; border: none; border-radius: 8px;"
    " padding: 10px 26px; font-weight: 600; }"
    "QPushButton:hover { background: #ff8f47; }"
    "QPushButton:disabled { background: %(line)s; color: %(faint)s; }"
) % PALETTE


class SpeedTestWorker(QThread):
    """Runs the test away from the window, so the window never freezes. It reports back with signals."""

    progress = Signal(str, float, float)  # phase, value, fraction done
    finished_ok = Signal(dict)
    failed = Signal(str)
    stopped = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.cancel_event = threading.Event()

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        try:
            result = run_test(lambda phase, value, fraction: self.progress.emit(phase, value, fraction),
                              self.cancel_event)
        except SpeedTestCancelled:
            self.stopped.emit()
        except SpeedTestError as error:
            self.failed.emit(str(error))
        except Exception as error:  # anything unexpected is shown instead of silently killing the thread
            self.failed.emit("The speed test stopped unexpectedly: %s" % error)
        else:
            self.finished_ok.emit(result)


class SpeedTestPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.worker = None
        self.samples = []

        heading = QLabel("Speed Test")
        heading.setObjectName("pageTitle")
        sub = QLabel("Check your internet download and upload speed")
        sub.setObjectName("pageSub")
        note = QLabel(
            "The test uses Cloudflare's public speed test servers and takes about 25 seconds. It uses data "
            "in proportion to your speed, so on a fast connection it can be 100 MB or more. Results are "
            "saved on this computer."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Result card: download, upload, ping, then a live chart
        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 18, 24, 18)
        card_layout.setSpacing(10)

        self.down_value, self.down_unit = self._speed_labels("bigDown")
        self.up_value, self.up_unit = self._speed_labels("bigUp")
        self.ping_value = QLabel("-")
        self.ping_value.setObjectName("statValue")
        self.jitter_value = QLabel("-")
        self.jitter_value.setObjectName("statValue")

        figures = QHBoxLayout()
        figures.setSpacing(36)
        figures.addLayout(self._figure("Download", self.down_value, self.down_unit), 3)
        figures.addLayout(self._figure("Upload", self.up_value, self.up_unit), 3)
        latency = QVBoxLayout()
        latency.setSpacing(2)
        latency.addWidget(self._caption("Ping"))
        latency.addWidget(self.ping_value)
        latency.addSpacing(6)
        latency.addWidget(self._caption("Jitter"))
        latency.addWidget(self.jitter_value)
        figures.addLayout(latency, 2)
        card_layout.addLayout(figures)

        self.chart = Sparkline()
        self.chart.setMinimumHeight(150)
        card_layout.addWidget(self.chart)

        self.status = QLabel("Ready when you are.")
        self.status.setObjectName("pageSub")
        self.start_button = QPushButton("Start test")
        self.start_button.setStyleSheet(_START_BUTTON_STYLE)
        self.start_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.start_button.clicked.connect(self._start_or_cancel)
        action_row = QHBoxLayout()
        action_row.setSpacing(14)
        action_row.addWidget(self.status, 1)
        action_row.addWidget(self.start_button)
        card_layout.addLayout(action_row)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # History
        history_title = QLabel("History")
        history_title.setObjectName("cardTitle")
        self.clear_button = QPushButton("Clear history")
        self.clear_button.setObjectName("toggle")
        self.clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_button.clicked.connect(self._clear_history)
        history_row = QHBoxLayout()
        history_row.addWidget(history_title, 1)
        history_row.addWidget(self.clear_button)

        self.model = RowTableModel(HISTORY_COLUMNS, parent=self)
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
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(HISTORY_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)  # newest first

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(12)
        layout.addWidget(card)
        layout.addWidget(self.warning)
        layout.addSpacing(14)
        layout.addLayout(history_row)
        layout.addSpacing(6)
        layout.addWidget(self.table, 1)
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        self._load_history()

        # Make sure a running test is stopped cleanly when the app closes.
        QApplication.instance().aboutToQuit.connect(self.shutdown)

    @staticmethod
    def _caption(text):
        label = QLabel(text)
        label.setObjectName("statCaption")
        return label

    @staticmethod
    def _speed_labels(object_name):
        value = QLabel("-")
        value.setObjectName(object_name)
        unit = QLabel("Mbps")
        unit.setObjectName("bigUnit")
        return value, unit

    def _figure(self, caption, value, unit):
        column = QVBoxLayout()
        column.setSpacing(2)
        column.addWidget(self._caption(caption))
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(value)
        row.addWidget(unit, 0, Qt.AlignmentFlag.AlignBottom)
        row.addStretch(1)
        column.addLayout(row)
        return column

    @staticmethod
    def _show_speed(value_label, unit_label, bytes_per_second):
        number, unit = format_rate(bytes_per_second)
        value_label.setText(number)
        unit_label.setText(unit)

    # ---- running a test ----

    def _start_or_cancel(self):
        if self.worker is not None:
            self.status.setText("Cancelling...")
            self.start_button.setEnabled(False)
            self.worker.cancel()
            return
        self.warning.hide()
        self.samples = []
        for value, unit in ((self.down_value, self.down_unit), (self.up_value, self.up_unit)):
            value.setText("-")
            unit.setText("Mbps")
        self.ping_value.setText("-")
        self.jitter_value.setText("-")
        self.chart.set_data([], [])
        self.status.setText("Measuring latency...")
        self.start_button.setText("Cancel")

        self.worker = SpeedTestWorker(self)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished_ok.connect(self._on_finished)
        self.worker.failed.connect(self._on_failed)
        self.worker.stopped.connect(self._on_stopped)
        self.worker.finished.connect(self._on_thread_finished)
        self.worker.start()

    def _on_progress(self, phase, value, fraction):
        if phase == "ping":
            self.ping_value.setText("%.0f ms" % value)
            return
        if phase in ("download", "upload"):
            self.status.setText("Testing %s... %d%%" % (phase, round(fraction * 100)))
            self.samples.append(value)
            if phase == "download":
                self._show_speed(self.down_value, self.down_unit, value)
                self.chart.set_data(self.samples, [])
            else:
                self._show_speed(self.up_value, self.up_unit, value)
                self.chart.set_data([], self.samples)
        elif phase == "download_done":
            self._show_speed(self.down_value, self.down_unit, value)
            self.samples = []
        elif phase == "upload_done":
            self._show_speed(self.up_value, self.up_unit, value)

    def _on_finished(self, result):
        self.ping_value.setText("%.0f ms" % result["ping_ms"])
        self.jitter_value.setText("%.1f ms" % result["jitter_ms"])
        self._show_speed(self.down_value, self.down_unit, result["download"])
        self._show_speed(self.up_value, self.up_unit, result["upload"])
        self.status.setText("Finished. Server: %s." % result["server"])
        try:
            save_result(result)
        except OSError as error:
            self.warning.setText("The result could not be saved to the history: %s" % error)
            self.warning.show()
        self._load_history()

    def _on_failed(self, message):
        self.status.setText("The test did not finish.")
        self.warning.setText(message)
        self.warning.show()

    def _on_stopped(self):
        self.status.setText("Cancelled.")

    def _on_thread_finished(self):
        if self.worker is not None:
            self.worker.deleteLater()
            self.worker = None
        self.start_button.setText("Start test")
        self.start_button.setEnabled(True)

    def shutdown(self):
        """Stop a running test and wait for it, so the app can close without errors."""
        if self.worker is not None:
            self.worker.cancel()
            self.worker.wait(5000)

    # ---- history ----

    def _load_history(self):
        rows = history_rows(load_history())
        self.model.update(rows)
        count = len(rows)
        self.summary.setText("%d test%s saved." % (count, "" if count == 1 else "s") if count else "No tests saved yet.")

    def _clear_history(self):
        try:
            clear_history()
        except OSError as error:
            self.warning.setText("The history could not be cleared: %s" % error)
            self.warning.show()
            return
        self._load_history()