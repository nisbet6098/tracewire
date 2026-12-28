"""The Export page: save what Tracewire sees right now to CSV or JSON files."""

from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from .connections import collect_connections
from .exporters import DATASETS, build_datasets, export
from .hosts import HostResolver
from .theme import PALETTE

REFRESH_MS = 2000

_EXPORT_BUTTON_STYLE = (
    "QPushButton { background: %(accent)s; color: %(bg)s; border: none; border-radius: 8px;"
    " padding: 10px 26px; font-weight: 600; }"
    "QPushButton:hover { background: #ff8f47; }"
    "QPushButton:disabled { background: %(line)s; color: %(faint)s; }"
) % PALETTE


def _default_folder():
    documents = Path.home() / "Documents"
    return documents if documents.is_dir() else Path.home()


class ExportPage(QWidget):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.resolver = HostResolver()  # filled in while the page is open, so host names are ready when you export
        self.folder = _default_folder()
        self.datasets = {}

        heading = QLabel("Export")
        heading.setObjectName("pageTitle")
        sub = QLabel("Save traffic data to a file")
        sub.setObjectName("pageSub")
        note = QLabel(
            "Each export is a snapshot of what is happening right now. The files contain program names and "
            "IP addresses, so check them before you share them."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Card 1: what to export
        self.picks = {}
        self.counts = {}
        pick_card, pick_layout = self._card("What to export")
        for key, title, description in DATASETS:
            button = self._toggle(title)
            button.setChecked(True)
            button.setMinimumWidth(150)
            button.toggled.connect(self._update_button)
            about = QLabel(description)
            about.setObjectName("pageSub")
            count = QLabel("0 rows")
            count.setObjectName("detailValue")
            count.setMinimumWidth(90)
            count.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row = QHBoxLayout()
            row.setSpacing(14)
            row.addWidget(button)
            row.addWidget(about, 1)
            row.addWidget(count)
            pick_layout.addLayout(row)
            self.picks[key] = button
            self.counts[key] = count

        # Card 2: format and folder
        options_card, options_layout = self._card("Format and location")
        self.csv_button = self._toggle("CSV  (opens in Excel)")
        self.json_button = self._toggle("JSON  (for scripts and tools)")
        self.csv_button.setChecked(True)
        self.formats = QButtonGroup(self)
        self.formats.setExclusive(True)
        self.formats.addButton(self.csv_button)
        self.formats.addButton(self.json_button)
        format_row = QHBoxLayout()
        format_row.setSpacing(10)
        format_row.addWidget(self.csv_button)
        format_row.addWidget(self.json_button)
        format_row.addStretch(1)
        options_layout.addLayout(format_row)

        self.folder_label = QLabel("")
        self.folder_label.setObjectName("detailValue")
        self.folder_label.setWordWrap(True)
        self.folder_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        change_button = QPushButton("Change folder")
        change_button.setObjectName("toggle")
        change_button.setCursor(Qt.CursorShape.PointingHandCursor)
        change_button.clicked.connect(self._choose_folder)
        folder_row = QHBoxLayout()
        folder_row.setSpacing(14)
        folder_row.addWidget(self.folder_label, 1)
        folder_row.addWidget(change_button)
        options_layout.addSpacing(6)
        options_layout.addLayout(folder_row)

        # The export button and its result
        self.export_button = QPushButton("Export")
        self.export_button.setStyleSheet(_EXPORT_BUTTON_STYLE)
        self.export_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_button.clicked.connect(self._export)
        self.open_button = QPushButton("Open folder")
        self.open_button.setObjectName("toggle")
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self._open_folder)
        self.open_button.hide()
        self.result = QLabel("")
        self.result.setWordWrap(True)
        action_row = QHBoxLayout()
        action_row.setSpacing(14)
        action_row.addWidget(self.export_button)
        action_row.addWidget(self.result, 1)
        action_row.addWidget(self.open_button)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(12)
        layout.addWidget(pick_card)
        layout.addSpacing(12)
        layout.addWidget(options_card)
        layout.addSpacing(16)
        layout.addWidget(self.warning)
        layout.addLayout(action_row)
        layout.addStretch(1)

        self._show_folder()

        # The row counts only update while the page is on screen (see showEvent / hideEvent).
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)

    @staticmethod
    def _toggle(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCheckable(True)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    @staticmethod
    def _card(title):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)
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

    def _show_folder(self):
        self.folder_label.setText(str(self.folder))

    def _selected_keys(self):
        return [key for key, _title, _description in DATASETS if self.picks[key].isChecked()]

    def _update_button(self, *_):
        self.export_button.setEnabled(bool(self._selected_keys()))

    def _collect(self):
        """Take a fresh snapshot. Returns False (and shows why) if the connection list is blocked."""
        try:
            connections = collect_connections()
        except PermissionError as error:
            self.warning.setText(str(error))
            self.warning.show()
            return False
        self.warning.hide()
        self.datasets = build_datasets(connections, list(self.monitor.engine.alerts.values()), self.resolver)
        return True

    def refresh(self):
        if not self._collect():
            return
        for key, label in self.counts.items():
            rows = len(self.datasets[key]["rows"])
            label.setText("%d row%s" % (rows, "" if rows == 1 else "s"))

    def _choose_folder(self):
        chosen = QFileDialog.getExistingDirectory(self, "Choose where to save", str(self.folder))
        if chosen:
            self.folder = Path(chosen)
            self._show_folder()

    def _open_folder(self):
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.folder)))

    def _export(self):
        keys = self._selected_keys()
        if not keys or not self._collect():
            return
        fmt = "json" if self.json_button.isChecked() else "csv"
        try:
            written = export(self.datasets, keys, self.folder, fmt)
        except OSError as error:
            self.result.setText("")
            self.open_button.hide()
            self.warning.setText("Could not save the files: %s" % error)
            self.warning.show()
            return
        self.warning.hide()
        self.result.setStyleSheet("color: %s;" % PALETTE["ok"])
        self.result.setText("Saved %d file%s to %s" % (len(written), "" if len(written) == 1 else "s", self.folder))
        self.open_button.show()