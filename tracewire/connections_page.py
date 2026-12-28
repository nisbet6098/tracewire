"""The Connections page: a live, searchable table of every network connection on this computer."""

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .connection_model import COLUMN_WIDTHS, ConnectionFilter, ConnectionModel
from .connections import collect_connections

REFRESH_MS = 2000


class ConnectionsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        heading = QLabel("Connections")
        heading.setObjectName("pageTitle")
        sub = QLabel("Every active conversation on this computer")
        sub.setObjectName("pageSub")

        # Toolbar: search, two toggles, and a count
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by program, address, port or service")
        self.search.setClearButtonEnabled(True)
        self.internet_button = self._toggle_button("Internet only")
        self.listening_button = self._toggle_button("Show listening ports")
        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.internet_button)
        toolbar.addWidget(self.listening_button)
        toolbar.addWidget(self.summary)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # The table
        self.model = ConnectionModel(self)
        self.proxy = ConnectionFilter(self)
        self.proxy.setSourceModel(self.model)

        self.table = QTableView()
        self.table.setObjectName("connections")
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
        for column, width in enumerate(COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(16)
        layout.addLayout(toolbar)
        layout.addSpacing(8)
        layout.addWidget(self.warning)
        layout.addWidget(self.table, 1)

        self.search.textChanged.connect(self._apply_filters)
        self.internet_button.toggled.connect(self._apply_filters)
        self.listening_button.toggled.connect(self._apply_filters)

        # The page only refreshes while it is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    @staticmethod
    def _toggle_button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start(REFRESH_MS)

    def hideEvent(self, event):
        super().hideEvent(event)
        self.timer.stop()

    def _apply_filters(self, *_):
        self.proxy.set_filters(
            self.search.text(),
            self.internet_button.isChecked(),
            self.listening_button.isChecked(),
        )
        self._update_summary()

    def _update_summary(self):
        shown = self.proxy.rowCount()
        hidden = self.model.rowCount() - shown
        text = "%d shown" % shown
        if hidden > 0:
            text += ", %d hidden by filters" % hidden
        self.summary.setText(text)

    def refresh(self):
        try:
            rows = collect_connections()
        except PermissionError as error:
            self.warning.setText(str(error))
            self.warning.show()
            return
        self.warning.hide()
        self.model.update(rows)
        self._update_summary()