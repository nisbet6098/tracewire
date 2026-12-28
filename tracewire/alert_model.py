"""Table model and filter for the alerts table."""

from PySide6.QtCore import QSortFilterProxyModel, Qt

from .table_model import RowTableModel

ALERT_COLUMNS = ["Severity", "Alert", "Details", "Program", "First seen", "Last seen", "Status"]
ALERT_COLUMN_WIDTHS = [90, 250, 420, 150, 100, 100]
SEVERITY_COLUMN = 0

# Severity text -> palette colour
_SEVERITY_COLORS = {"High": "bad", "Medium": "warn", "Low": "muted"}


class AlertModel(RowTableModel):
    def __init__(self, parent=None):
        super().__init__(ALERT_COLUMNS, SEVERITY_COLUMN, "severity", _SEVERITY_COLORS, parent)


class AlertFilter(QSortFilterProxyModel):
    """Sorts the table and hides rows that do not match the search box or the cleared toggle."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.show_cleared = True
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_filters(self, text, show_cleared):
        self.words = text.lower().split()
        self.show_cleared = show_cleared
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        if not row["active"] and not self.show_cleared:
            return False
        return all(word in row["search"] for word in self.words)