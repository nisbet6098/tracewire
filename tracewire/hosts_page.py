"""The Hosts page: who this computer is talking to, grouped by the computer on the other end."""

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

from .connections import collect_connections
from .host_model import HOST_COLUMN_WIDTHS, HostFilter, HostModel
from .hosts import HostResolver, group_hosts

REFRESH_MS = 2000


class HostsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.resolver = HostResolver()

        heading = QLabel("Hosts")
        heading.setObjectName("pageTitle")
        sub = QLabel("Who this computer is talking to")
        sub.setObjectName("pageSub")

        # Toolbar: search and three toggles
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by name, address, program or port")
        self.search.setClearButtonEnabled(True)
        self.internet_button = self._toggle_button("Internet only")
        self.local_button = self._toggle_button("Include this computer")
        self.names_button = self._toggle_button("Look up host names")
        self.names_button.setChecked(True)
        self.names_button.setToolTip(
            "Asks your DNS server for the name of each address. Turn off to stop these lookups."
        )

        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.internet_button)
        toolbar.addWidget(self.local_button)
        toolbar.addWidget(self.names_button)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # The table
        self.model = HostModel(self)
        self.proxy = HostFilter(self)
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
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(HOST_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)  # busiest hosts first

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")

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
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        self.search.textChanged.connect(self._apply_filters)
        self.internet_button.toggled.connect(self._apply_filters)
        self.local_button.toggled.connect(self._apply_filters)
        self.names_button.toggled.connect(self._on_names_toggled)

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

    def _on_names_toggled(self, *_):
        self.refresh()

    def _apply_filters(self, *_):
        self.proxy.set_filters(
            self.search.text(),
            self.internet_button.isChecked(),
            self.local_button.isChecked(),
        )
        self._update_summary()

    def _update_summary(self):
        shown = self.proxy.rowCount()
        hidden = self.model.rowCount() - shown
        text = "%d hosts shown" % shown
        if hidden > 0:
            text += ", %d hidden by filters" % hidden
        self.summary.setText(text)

    def refresh(self):
        try:
            connections = collect_connections()
        except PermissionError as error:
            self.warning.setText(str(error))
            self.warning.show()
            return
        self.warning.hide()
        resolver = self.resolver if self.names_button.isChecked() else None
        self.model.update(group_hosts(connections, resolver))
        self._update_summary()