"""A reusable table model that holds a list of rows and updates only what changed."""

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor

from .theme import PALETTE


class RowTableModel(QAbstractTableModel):
    """Every row is a dict with:
        "key"    a value that is unique and stays the same for that row
        "cells"  the text shown, one entry per column
        "sort"   what each column sorts by, one entry per column (numbers or text, never mixed in a column)

    update() changes only what differs, so the table never flickers and your scroll position,
    selection and sort order survive every refresh.

    Optional colouring: pass tint_column, tint_field and tints. The text found in row[tint_field] is looked
    up in tints (text -> palette colour name) and used as the text colour of that column."""

    def __init__(self, columns, tint_column=None, tint_field=None, tints=None, parent=None):
        super().__init__(parent)
        self.columns = list(columns)
        self._tint_column = tint_column
        self._tint_field = tint_field
        self._brushes = {text: QBrush(QColor(PALETTE[name])) for text, name in (tints or {}).items()}
        self._rows = []

    def row_at(self, row):
        return self._rows[row]

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self._rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return row["cells"][column]
        if role == Qt.ItemDataRole.UserRole:
            return row["sort"][column]
        if (
            role == Qt.ItemDataRole.ForegroundRole
            and self._tint_column is not None
            and column == self._tint_column
        ):
            return self._brushes.get(row.get(self._tint_field))
        return None

    def update(self, new_rows):
        """Bring the table in line with a fresh list of rows."""
        fresh = {row["key"]: row for row in new_rows}

        # 1. Remove rows that are gone (bottom to top so row numbers stay valid).
        for position in reversed(range(len(self._rows))):
            if self._rows[position]["key"] not in fresh:
                self.beginRemoveRows(QModelIndex(), position, position)
                del self._rows[position]
                self.endRemoveRows()

        # 2. Refresh rows that are still there but have changed.
        for position, current in enumerate(self._rows):
            latest = fresh.pop(current["key"])
            if latest != current:
                self._rows[position] = latest
                self.dataChanged.emit(self.index(position, 0), self.index(position, len(self.columns) - 1))

        # 3. Whatever is left is new.
        if fresh:
            first = len(self._rows)
            self.beginInsertRows(QModelIndex(), first, first + len(fresh) - 1)
            self._rows.extend(fresh.values())
            self.endInsertRows()