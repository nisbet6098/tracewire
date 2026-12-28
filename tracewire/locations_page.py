"""The Locations page: where your internet connections go, and who owns the other end."""

import sqlite3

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
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .charts import BarList, DonutChart
from .connections import collect_connections
from .geoip import GeoCache, GeoResolver
from .locations import build_locations
from .settings import Settings
from .table_model import RowTableModel
from .theme import PALETTE

REFRESH_MS = 2000

LOCATION_COLUMNS = ["IP address", "Country", "City", "Organisation", "Connections", "Programs"]
LOCATION_COLUMN_WIDTHS = [170, 160, 130, 250, 110]
SETTING_KEY = "locations_enabled"


class LocationFilter(QSortFilterProxyModel):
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
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


class LocationsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.settings = Settings()
        self.resolver = None
        self.error = ""
        try:
            self.cache = GeoCache()
            self.resolver = GeoResolver(self.cache, enabled=bool(self.settings.get(SETTING_KEY, False)))
        except (sqlite3.Error, OSError) as error:
            self.cache = None
            self.error = "Location lookups are unavailable because their file could not be opened: %s" % error

        heading = QLabel("Locations")
        heading.setObjectName("pageTitle")
        sub = QLabel("Where your internet connections go, and who owns the other end")
        sub.setObjectName("pageSub")

        # The privacy card with the switch
        privacy = QFrame()
        privacy.setObjectName("card")
        privacy_layout = QHBoxLayout(privacy)
        privacy_layout.setContentsMargins(20, 14, 20, 14)
        privacy_layout.setSpacing(16)
        privacy_text = QLabel(
            "To find a country and owner, Tracewire sends each internet address you connect to (and nothing else) "
            "to the free ipwho.is service, up to 900 a day. Answers are saved on this computer for 30 days. "
            "This is off until you turn it on. Locations come from IP databases and are approximate."
        )
        privacy_text.setObjectName("pageSub")
        privacy_text.setWordWrap(True)
        self.enable_button = QPushButton("Look up locations")
        self.enable_button.setObjectName("toggle")
        self.enable_button.setCheckable(True)
        self.enable_button.setChecked(bool(self.resolver and self.resolver.enabled))
        self.enable_button.setEnabled(self.resolver is not None)
        self.enable_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.enable_button.toggled.connect(self._on_toggled)
        self.forget_button = QPushButton("Clear saved lookups")
        self.forget_button.setObjectName("toggle")
        self.forget_button.setEnabled(self.resolver is not None)
        self.forget_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.forget_button.clicked.connect(self._forget)
        buttons = QVBoxLayout()
        buttons.setSpacing(8)
        buttons.addWidget(self.enable_button)
        buttons.addWidget(self.forget_button)
        privacy_layout.addWidget(privacy_text, 1)
        privacy_layout.addLayout(buttons)

        # Charts
        self.donut = DonutChart()
        donut_card, donut_layout = self._card("Connections by country")
        donut_layout.addWidget(self.donut, 1)
        self.org_bars = BarList()
        org_card, org_layout = self._card("Top organisations")
        org_layout.addWidget(self.org_bars)
        org_layout.addStretch(1)
        top_row = QHBoxLayout()
        top_row.setSpacing(16)
        top_row.addWidget(donut_card, 3)
        top_row.addWidget(org_card, 2)

        # Search and table
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by address, country, organisation or program")
        self.search.setClearButtonEnabled(True)
        self.warning = QLabel(self.error)
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.setVisible(bool(self.error))

        self.model = RowTableModel(LOCATION_COLUMNS, parent=self)
        self.proxy = LocationFilter(self)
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
        self.table.setMinimumHeight(110)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(LOCATION_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(4, Qt.SortOrder.DescendingOrder)  # busiest hosts first

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")
        self.summary.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(10)
        layout.addWidget(privacy)
        layout.addSpacing(10)
        layout.addLayout(top_row, 2)
        layout.addSpacing(10)
        layout.addWidget(self.search)
        layout.addSpacing(8)
        layout.addWidget(self.warning)
        layout.addWidget(self.table, 3)
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        self.search.textChanged.connect(self.proxy.set_text)

        # The page only refreshes while it is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

        # Stop the background lookup thread cleanly when the app closes.
        QApplication.instance().aboutToQuit.connect(self._shutdown)

    def _shutdown(self):
        if self.resolver is not None:
            self.resolver.stop()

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
        self.resolver.set_enabled(checked)
        if not self.settings.set(SETTING_KEY, checked):
            self.warning.setText("The setting could not be saved, so it will reset next time: %s" % self.settings.error)
            self.warning.show()
        self.refresh()

    def _forget(self):
        try:
            self.cache.clear()
        except sqlite3.Error as error:
            self.warning.setText("Saved lookups could not be cleared: %s" % error)
            self.warning.show()
            return
        self.resolver.forget()
        self.refresh()

    def refresh(self):
        try:
            connections = collect_connections()
        except PermissionError as error:
            self.warning.setText(str(error))
            self.warning.show()
            return
        if not self.error:
            self.warning.hide()

        data = build_locations(connections, self.resolver)
        self.donut.set_items(data["countries"])
        self.org_bars.set_items([(_shorten(name), count, PALETTE["accent"]) for name, count in data["organisations"]])
        self.model.update(data["rows"])

        text = "%d internet host%s." % (data["hosts"], "" if data["hosts"] == 1 else "s")
        if self.resolver is None:
            pass
        elif not self.resolver.enabled:
            text += " Lookups are turned off. Switch them on above to see countries and organisations."
        else:
            waiting = self.resolver.queued()
            text += " %d looked up" % data["looked_up"]
            text += ", %d waiting." % waiting if waiting else "."
            reason = self.resolver.paused()
            if reason:
                text += " Lookups are paused: %s." % reason
            text += " %d lookups left today." % self.resolver.budget_left()
        self.summary.setText(text)