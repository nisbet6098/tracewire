"""The Alerts page: traffic that looks unusual, with a plain-English explanation for each alert.

Investigate (or double-click an alert) opens a window with everything Tracewire knows about that alert's program."""

from PySide6.QtCore import Qt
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

from .alert_model import ALERT_COLUMN_WIDTHS, AlertFilter, AlertModel
from .alerts import SEVERITIES
from .investigate_dialog import InvestigateDialog
from .theme import PALETTE

_SEVERITY_COLORS = {"High": PALETTE["bad"], "Medium": PALETTE["warn"], "Low": PALETTE["muted"]}
_NO_SELECTION = "Select an alert to see why it matters and what to do about it. Double-click it to investigate."


class AlertsPage(QWidget):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.investigate_window = None  # made the first time you investigate, then reused

        heading = QLabel("Alerts")
        heading.setObjectName("pageTitle")
        sub = QLabel("Traffic that looks unusual")
        sub.setObjectName("pageSub")
        note = QLabel(
            "Tracewire checks every few seconds, even while you are on another page. Alerts are based on "
            "connections and ports, not on what is inside the traffic, so treat them as a reason to look, "
            "not proof of a problem."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Three cards with the number of active alerts at each severity
        self.count_labels = {}
        cards = QHBoxLayout()
        cards.setSpacing(16)
        for severity in SEVERITIES:
            card = QFrame()
            card.setObjectName("card")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(20, 14, 20, 14)
            card_layout.setSpacing(2)
            caption = QLabel("%s severity" % severity)
            caption.setObjectName("statCaption")
            value = QLabel("0")
            value.setObjectName("statValue")
            value.setStyleSheet("color: %s;" % _SEVERITY_COLORS[severity])
            card_layout.addWidget(caption)
            card_layout.addWidget(value)
            cards.addWidget(card, 1)
            self.count_labels[severity] = value

        # Toolbar
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search alerts")
        self.search.setClearButtonEnabled(True)
        self.cleared_button = QPushButton("Show cleared alerts")
        self.cleared_button.setObjectName("toggle")
        self.cleared_button.setCheckable(True)
        self.cleared_button.setChecked(True)
        self.cleared_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.cleared_button.setToolTip("Cleared alerts are ones that have stopped happening.")
        self.forget_button = QPushButton("Clear history")
        self.forget_button.setObjectName("toggle")
        self.forget_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.forget_button.setToolTip("Forget alerts that have stopped. Alerts that are still happening stay.")
        toolbar = QHBoxLayout()
        toolbar.setSpacing(10)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.cleared_button)
        toolbar.addWidget(self.forget_button)

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # The alerts table
        self.model = AlertModel(self)
        self.proxy = AlertFilter(self)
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
        for column, width in enumerate(ALERT_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)  # most serious, still-active alerts first

        # The explanation for the selected alert
        self.explain_card = QFrame()
        self.explain_card.setObjectName("card")
        explain_layout = QVBoxLayout(self.explain_card)
        explain_layout.setContentsMargins(20, 14, 20, 14)
        explain_layout.setSpacing(4)
        self.explain_title = QLabel("")
        self.explain_title.setObjectName("cardTitle")
        self.explain_text = QLabel(_NO_SELECTION)
        self.explain_text.setObjectName("pageSub")
        self.explain_text.setWordWrap(True)
        explain_layout.addWidget(self.explain_title)
        explain_layout.addWidget(self.explain_text)

        self.investigate_button = QPushButton("Investigate")
        self.investigate_button.setObjectName("toggle")
        self.investigate_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.investigate_button.setToolTip("See the program's location on disk, its live connections and its history. "
                                           "Nothing is changed.")
        self.ignore_button = QPushButton("Ignore this alert")
        self.ignore_button.setObjectName("toggle")
        self.ignore_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.ignore_button.setToolTip("Stop showing this alert. You can bring it back in Settings.")
        self.trust_button = QPushButton("Trust this program")
        self.trust_button.setObjectName("toggle")
        self.trust_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.trust_button.setToolTip("Hide every alert about this program. You can undo this in Settings.")
        button_row = QHBoxLayout()
        button_row.setSpacing(10)
        button_row.addWidget(self.investigate_button)
        button_row.addWidget(self.ignore_button)
        button_row.addWidget(self.trust_button)
        button_row.addStretch(1)
        explain_layout.addSpacing(6)
        explain_layout.addLayout(button_row)

        self.summary = QLabel("")
        self.summary.setObjectName("pageSub")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(12)
        layout.addLayout(cards)
        layout.addSpacing(12)
        layout.addLayout(toolbar)
        layout.addSpacing(8)
        layout.addWidget(self.warning)
        layout.addWidget(self.table, 1)
        layout.addSpacing(8)
        layout.addWidget(self.explain_card)
        layout.addSpacing(6)
        layout.addWidget(self.summary)

        self.search.textChanged.connect(self._apply_filters)
        self.cleared_button.toggled.connect(self._apply_filters)
        self.forget_button.clicked.connect(self.monitor.clear_history)
        self.table.selectionModel().currentRowChanged.connect(self._show_selected)
        self.investigate_button.clicked.connect(self._investigate_selected)
        self.table.doubleClicked.connect(self._investigate_selected)
        self.ignore_button.clicked.connect(self._ignore_selected)
        self.trust_button.clicked.connect(self._trust_selected)
        self.monitor.changed.connect(self.refresh)
        self.refresh()

    def focus_alert(self, key):
        """Select the alert with this key and show its explanation (used when you click a pop-up).
        Returns False if that alert is no longer on the list."""
        self.refresh()  # make sure the newest alerts are in the table
        position = next((p for p in range(self.model.rowCount()) if self.model.row_at(p)["key"] == key), None)
        if position is None:
            return False
        index = self.proxy.mapFromSource(self.model.index(position, 0))
        if not index.isValid():  # hidden by the search box or the cleared toggle: show everything again
            self.search.clear()
            self.cleared_button.setChecked(True)
            index = self.proxy.mapFromSource(self.model.index(position, 0))
            if not index.isValid():
                return False
        self.table.setCurrentIndex(index)
        self.table.scrollTo(index)
        self.table.setFocus()
        return True

    def _apply_filters(self, *_):
        self.proxy.set_filters(self.search.text(), self.cleared_button.isChecked())
        self._update_summary()
        self._show_selected()

    def _selected_row(self):
        index = self.table.currentIndex()
        if not index.isValid():
            return None
        return self.model.row_at(self.proxy.mapToSource(index).row())

    def _investigate_selected(self, *_):
        row = self._selected_row()
        if row is None:
            return
        if self.investigate_window is None:
            self.investigate_window = InvestigateDialog(self.monitor, self.window())
        self.investigate_window.investigate(row["key"])

    def _ignore_selected(self):
        row = self._selected_row()
        if row is None:
            return
        rules = self.monitor.rules
        label = row["title"] if not rules.can_trust(row["program"]) else "%s (%s)" % (row["title"], row["program"])
        rules.ignore(row["key"], label)
        self.monitor.rules_changed()

    def _trust_selected(self):
        row = self._selected_row()
        if row is None:
            return
        self.monitor.rules.trust(row["program"])
        self.monitor.rules_changed()

    def _show_selected(self, *_):
        row = self._selected_row()
        self.investigate_button.setEnabled(row is not None)
        self.ignore_button.setEnabled(row is not None)
        self.trust_button.setEnabled(row is not None and self.monitor.rules.can_trust(row["program"]))
        self.trust_button.setToolTip("Hide every alert about this program. You can undo this in Settings."
                                     if row is None else "Hide every alert about %s. You can undo this in Settings."
                                     % row["program"])
        if row is None:
            self.explain_title.setText("")
            self.explain_text.setText(_NO_SELECTION)
            return
        self.explain_title.setText("%s: %s" % (row["severity"], row["title"]))
        self.explain_text.setText("%s\n\n%s" % (row["detail"], row["advice"]))

    def _update_summary(self):
        active = sum(1 for position in range(self.model.rowCount()) if self.model.row_at(position)["active"])
        cleared = self.model.rowCount() - active
        if active == 0:
            text = "No active alerts."
        else:
            text = "%d active alert%s." % (active, "" if active == 1 else "s")
        if cleared:
            text += " %d cleared." % cleared
        rules = self.monitor.rules
        if rules.ignored or rules.trusted:
            text += " Hidden by your rules: %d ignored alert%s, %d trusted program%s (see Settings)." % (
                len(rules.ignored), "" if len(rules.ignored) == 1 else "s",
                len(rules.trusted), "" if len(rules.trusted) == 1 else "s")
        self.summary.setText(text)

    def refresh(self):
        message = self.monitor.error or self.monitor.rules.error
        if message:
            self.warning.setText(message)
            self.warning.show()
        else:
            self.warning.hide()

        counts = self.monitor.engine.active_counts()
        for severity, label in self.count_labels.items():
            label.setText(str(counts[severity]))

        self.model.update(self.monitor.engine.rows())
        self._update_summary()
        self._show_selected()