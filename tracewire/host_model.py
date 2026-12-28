"""Table model and filter for the Hosts page."""

from PySide6.QtCore import QSortFilterProxyModel, Qt

from .table_model import RowTableModel

HOST_COLUMNS = ["Host name", "IP address", "Network", "Connections", "Programs", "Services", "Remote ports"]
HOST_COLUMN_WIDTHS = [260, 170, 120, 110, 220, 200]


class HostModel(RowTableModel):
    def __init__(self, parent=None):
        super().__init__(HOST_COLUMNS, parent=parent)


class HostFilter(QSortFilterProxyModel):
    """Sorts the table and hides rows that do not match the search box and the toggles."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.internet_only = False
        self.include_local = False
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_filters(self, text, internet_only, include_local):
        self.words = text.lower().split()
        self.internet_only = internet_only
        self.include_local = include_local
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        if row["network"] == "This computer" and not self.include_local:
            return False
        if self.internet_only and not row["internet"]:
            return False
        return all(word in row["search"] for word in self.words)