"""Table model and filter for the Connections page."""

from PySide6.QtCore import QSortFilterProxyModel, Qt

from .table_model import RowTableModel

COLUMNS = ["Program", "PID", "Protocol", "Local address", "Remote address", "Service", "Status", "Network"]
COLUMN_WIDTHS = [170, 70, 80, 190, 190, 170, 100, 120]
STATUS_COLUMN = COLUMNS.index("Status")

# Status text -> palette colour
_STATUS_COLORS = {"Connected": "ok", "Listening": "inbound", "Connecting": "warn", "Closing": "faint"}


class ConnectionModel(RowTableModel):
    def __init__(self, parent=None):
        super().__init__(COLUMNS, STATUS_COLUMN, "status", _STATUS_COLORS, parent)


class ConnectionFilter(QSortFilterProxyModel):
    """Sorts the table and hides rows that do not match the search box and the toggles."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.internet_only = False
        self.show_listening = False
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_filters(self, text, internet_only, show_listening):
        self.words = text.lower().split()
        self.internet_only = internet_only
        self.show_listening = show_listening
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        if row["listening"] and not self.show_listening:
            return False
        if self.internet_only and not row["internet"]:
            return False
        return all(word in row["search"] for word in self.words)