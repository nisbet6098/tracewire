"""The Protocols page: connections broken down by service, transport and port."""

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .charts import BarList, DonutChart
from .connections import collect_connections
from .port_model import PORT_COLUMN_WIDTHS, PortFilter, PortModel
from .protocols import port_rows, summarize
from .theme import PALETTE

REFRESH_MS = 2000

_TRANSPORT_COLORS = {"TCP": PALETTE["inbound"], "UDP": PALETTE["outbound"]}
_SCOPE_COLORS = {"Internet": PALETTE["inbound"], "Local network": PALETTE["ok"], "This computer": PALETTE["faint"]}


class ProtocolsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)

        heading = QLabel("Protocols")
        heading.setObjectName("pageTitle")
        sub = QLabel("Traffic broken down by protocol and port")
        sub.setObjectName("pageSub")
        note = QLabel(
            "This page counts connections, not data volume. Showing how much data each protocol "
            "carries needs packet capture, which comes in a later step."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Left card: donut of connections by service
        self.donut = DonutChart()
        donut_card, donut_layout = self._card("Connections by service")
        donut_layout.addWidget(self.donut, 1)

        # Right card: two small bar lists
        self.transport_bars = BarList()
        self.scope_bars = BarList()
        stats_card, stats_layout = self._card("Transport")
        stats_layout.addWidget(self.transport_bars)
        scope_title = QLabel("Where connections go")
        scope_title.setObjectName("cardTitle")
        stats_layout.addSpacing(8)
        stats_layout.addWidget(scope_title)
        stats_layout.addWidget(self.scope_bars)
        stats_layout.addStretch(1)

        top_row = QHBoxLayout()
        top_row.setSpacing(16)
        top_row.addWidget(donut_card, 3)
        top_row.addWidget(stats_card, 2)

        # Toolbar
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by port, service or program")
        self.search.setClearButtonEnabled(True)
        self.listening_button = QPushButton("Include listening ports")
        self.listening_button.setObjectName("toggle")
        self.listening_button.setCheckable(True)
        self.listening_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.listening_button.setToolTip(
            "Listening ports are the doors this computer keeps open for other computers to connect to."
        )
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.listening_button)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # The ports table
        self.model = PortModel(self)
        self.proxy = PortFilter(self)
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
        for column, width in enumerate(PORT_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(4, Qt.SortOrder.DescendingOrder)  # busiest ports first

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(12)
        layout.addLayout(top_row)
        layout.addSpacing(12)
        layout.addLayout(toolbar)
        layout.addSpacing(8)
        layout.addWidget(self.warning)
        layout.addWidget(self.table, 1)
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        self.search.textChanged.connect(self._apply_filters)
        self.listening_button.toggled.connect(self._apply_filters)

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

    def _apply_filters(self, *_):
        self.proxy.set_filters(self.search.text(), self.listening_button.isChecked())
        self._update_summary()

    def _update_summary(self):
        shown = self.proxy.rowCount()
        hidden = self.model.rowCount() - shown
        text = "%d ports shown" % shown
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

        totals = summarize(connections)
        self.donut.set_items(totals["services"])
        self.transport_bars.set_items([(name, count, _TRANSPORT_COLORS[name]) for name, count in totals["transport"]])
        self.scope_bars.set_items([(name, count, _SCOPE_COLORS[name]) for name, count in totals["scope"]])

        self.model.update(port_rows(connections))
        self._update_summary()