"""Table model and filter for the ports table on the Protocols page."""

from PySide6.QtCore import QSortFilterProxyModel, Qt

from .table_model import RowTableModel

PORT_COLUMNS = ["Port", "Transport", "Service", "Type", "Connections", "Hosts", "Programs"]
PORT_COLUMN_WIDTHS = [80, 100, 190, 110, 120, 80]
TYPE_COLUMN = PORT_COLUMNS.index("Type")

# Type text -> palette colour. Listening ports stand out, because they are what others can reach.
_TYPE_COLORS = {"Outgoing": "muted", "Incoming": "inbound", "Listening": "warn"}


class PortModel(RowTableModel):
    def __init__(self, parent=None):
        super().__init__(PORT_COLUMNS, TYPE_COLUMN, "kind", _TYPE_COLORS, parent)


class PortFilter(QSortFilterProxyModel):
    """Sorts the table and hides rows that do not match the search box and the listening toggle."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.include_listening = False
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_filters(self, text, include_listening):
        self.words = text.lower().split()
        self.include_listening = include_listening
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        if row["kind"] == "Listening" and not self.include_listening:
            return False
        return all(word in row["search"] for word in self.words)