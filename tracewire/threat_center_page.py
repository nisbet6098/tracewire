"""The Threat Center: detect, triage and investigate threats, with threat feeds, vulnerabilities and news alongside.

Sub-tabs along the top. Detections (the triage queue), Cases (investigations of confirmed threats) and Feeds work now;
the others are built in later steps of the Threat Center plan and say which one. Nothing here ever blocks or changes
anything on its own.
"""

import html
import urllib.parse
from pathlib import Path

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QGuiApplication, QImage
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSplitter,
    QTableView,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import cases as C
from . import detections as D
from . import evidence as E
from . import report as R
from . import threatfeeds
from .intel_page import IntelTab
from .investigate_dialog import InvestigateDialog
from .table_model import RowTableModel
from .settings import Settings
from .theme import PALETTE
from .threats_page import ThreatsPage

COLUMNS = ["Status", "Severity", "Detection", "Program", "Times", "First seen", "Last seen", "Live"]
COLUMN_WIDTHS = [115, 90, 400, 120, 60, 125, 125]
STATUS_TINTS = {D.NEW: "bad", D.INVESTIGATING: "warn", D.CONFIRMED: "bad", D.FALSE_POSITIVE: "faint",
                D.RESOLVED: "ok"}
FILTERS = (  # (key, button text, statuses shown)
    ("open", "Open", D.OPEN_STATUSES),
    (D.NEW, "New", (D.NEW,)),
    (D.INVESTIGATING, "Investigating", (D.INVESTIGATING,)),
    (D.CONFIRMED, "Confirmed", (D.CONFIRMED,)),
    (D.FALSE_POSITIVE, "False positive", (D.FALSE_POSITIVE,)),
    (D.RESOLVED, "Resolved", (D.RESOLVED,)),
    ("all", "All", None),
)
COMING = {
    "Overview": ("T7", "Threat level at a glance: open detections and cases, what is new since you last looked, feed "
                       "health, the latest critical CVEs and headlines."),
    "Cases": ("T3", "A confirmed detection becomes a case: a timeline from History, the program and what started it, "
                    "the file's SHA-256 hash and signature, every indicator, your notes, a response checklist and a "
                    "case report to export."),
    "Intel lookup": ("T4", "Check any IP address, domain or file hash against every feed, with one-click links to "
                           "VirusTotal, AbuseIPDB and similar services (opened in your browser)."),
    "Vulnerabilities": ("T5", "The software installed on this computer checked against CISA's Known Exploited "
                              "Vulnerabilities, NVD (CVSS scores) and EPSS, ranked by what to update first."),
    "Threat News": ("T6", "The latest advisories and CVEs: NCSC first, then CISA, new KEV entries and vendor "
                          "bulletins, with anything that affects your software highlighted."),
}


def tab_style():
    return """
QTabWidget::pane { border: none; }
QTabBar::tab {
    background: transparent; color: %(muted)s; padding: 8px 16px; margin-right: 4px;
    border: 1px solid transparent; border-radius: 6px;
}
QTabBar::tab:selected { color: %(text)s; background: %(panel)s; border-color: %(line)s; }
QTabBar::tab:hover:!selected { color: %(text)s; }
""" % PALETTE


class ComingTab(QWidget):
    def __init__(self, title, parent=None):
        super().__init__(parent)
        step, text = COMING[title]
        card = QFrame()
        card.setObjectName("card")
        inner = QVBoxLayout(card)
        inner.setContentsMargins(20, 16, 20, 16)
        name = QLabel("%s - coming in %s" % (title, step))
        name.setObjectName("cardTitle")
        about = QLabel(text)
        about.setObjectName("pageSub")
        about.setWordWrap(True)
        inner.addWidget(name)
        inner.addWidget(about)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.addWidget(card)
        layout.addStretch(1)


class FalsePositiveDialog(QDialog):
    """Asks why, and whether to dismiss this once or never flag it again."""

    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Mark as false positive")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; }" % PALETTE)
        heading = QLabel(title)
        heading.setObjectName("cardTitle")
        heading.setWordWrap(True)
        self.reason = QLineEdit()
        self.reason.setPlaceholderText("Why is it a false positive? For example: my own test server")
        self.once = QRadioButton("Dismiss this one. If it happens again, it comes back as New.")
        self.never = QRadioButton("Never flag this again (the same rule, program and address). You can undo this "
                                  "in Settings, under ignored alerts.")
        self.once.setChecked(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(10)
        layout.addWidget(heading)
        layout.addWidget(self.reason)
        layout.addWidget(self.once)
        layout.addWidget(self.never)
        layout.addWidget(buttons)
        self.resize(560, 220)


class ConfirmDialog(QDialog):
    """Confirm a detection as a real threat: open a new case for it, or add it to an open case."""

    def __init__(self, title, open_cases, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Confirm threat")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; }" % PALETTE)
        heading = QLabel(title)
        heading.setObjectName("cardTitle")
        heading.setWordWrap(True)
        about = QLabel("It will be marked Confirmed and investigated in a case: a timeline, a response checklist, "
                       "notes and (later) evidence and a report.")
        about.setObjectName("pageSub")
        about.setWordWrap(True)
        self.new_case = QRadioButton("Open a new case, named:")
        self.name = QLineEdit(title)
        self.existing = QRadioButton("Add it to an open case:")
        self.cases = QComboBox()
        for case_id, case_title in open_cases:
            self.cases.addItem("#%d  %s" % (case_id, case_title), case_id)
        self.existing.setEnabled(bool(open_cases))
        self.cases.setEnabled(bool(open_cases))
        self.new_case.setChecked(True)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        for widget in (heading, about, self.new_case, self.name, self.existing, self.cases, buttons):
            layout.addWidget(widget)
        self.resize(600, 300)

    def choice(self):
        """(case number or None for a new case, title for a new case)."""
        if self.existing.isChecked() and self.cases.count():
            return self.cases.currentData(), ""
        return None, self.name.text().strip()


class CloseCaseDialog(QDialog):
    """Closing a case asks for its outcome."""

    def __init__(self, title, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Close case")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; }" % PALETTE)
        heading = QLabel(title)
        heading.setObjectName("cardTitle")
        heading.setWordWrap(True)
        self.outcome = QComboBox()
        self.outcome.addItems(list(C.OUTCOMES))
        self.outcome.setStyleSheet(combo_style())
        self.note = QLineEdit()
        self.note.setPlaceholderText("Closing note (optional): what was found and done")
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        for widget in (heading, QLabel("Outcome:"), self.outcome, self.note, buttons):
            layout.addWidget(widget)
        self.resize(520, 220)


REPORT_SETTINGS = "case_report"


class ReportDialog(QDialog):
    """Options for a case report: the TLP marking, and optional branding (company, website, logo, analyst, client).
    The choices are remembered for the next report."""

    def __init__(self, title, options, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Export case report")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; } QLineEdit { background: %(panel_alt)s; color: %(text)s; "
                           "border: 1px solid %(line)s; border-radius: 6px; padding: 4px 8px; }" % PALETTE)
        heading = QLabel(title)
        heading.setObjectName("cardTitle")
        heading.setWordWrap(True)
        about = QLabel("Saves the case as one HTML page: summary, detections, evidence, indicators, checklist and "
                       "timeline. It opens in your browser, where Print and then Save as PDF makes a PDF.")
        about.setObjectName("pageSub")
        about.setWordWrap(True)

        self.tlp = QComboBox()
        self.tlp.addItems(list(R.TLP))
        self.tlp.setCurrentText(options.get("tlp") or R.TLP_DEFAULT)
        self.tlp.setStyleSheet(combo_style())
        self.tlp_meaning = QLabel("")
        self.tlp_meaning.setObjectName("pageSub")
        self.tlp_meaning.setWordWrap(True)
        self.tlp.currentTextChanged.connect(lambda text: self.tlp_meaning.setText(R.TLP.get(text, ("", "", ""))[2]))
        self.tlp_meaning.setText(R.TLP[self.tlp.currentText()][2])
        self.history = QCheckBox("Include the programs' past connections from History in the timeline")
        self.history.setChecked(bool(options.get("history", True)))

        self.branding = QCheckBox("Add my branding")
        self.branding.setChecked(bool(options.get("branding")))
        self.company = QLineEdit(options.get("company", ""))
        self.company.setPlaceholderText("Company name, e.g. NTcyber")
        self.website = QLineEdit(options.get("website", ""))
        self.website.setPlaceholderText("Website, e.g. ntcyber.com")
        self.analyst = QLineEdit(options.get("analyst", ""))
        self.analyst.setPlaceholderText("Your name")
        self.client = QLineEdit(options.get("client", ""))
        self.client.setPlaceholderText("Who the report is for (optional, not remembered)")
        self.logo = QLineEdit(options.get("logo", ""))
        self.logo.setPlaceholderText("Logo image (PNG, JPG, SVG; up to 1 MB)")
        browse = QPushButton("Browse...")
        browse.setObjectName("toggle")
        browse.clicked.connect(self._browse)
        logo_row = QHBoxLayout()
        logo_row.addWidget(self.logo, 1)
        logo_row.addWidget(browse)
        self.brand_box = QWidget()
        form = QFormLayout(self.brand_box)
        form.setContentsMargins(20, 0, 0, 0)
        form.addRow("Company", self.company)
        form.addRow("Website", self.website)
        form.addRow("Logo", logo_row)
        self.logo_background = QComboBox()
        self.logo_background.addItems(["Automatic", "Light (white)", "Dark"])
        self.logo_background.setCurrentIndex(max(0, R.LOGO_BACKGROUNDS.index(options.get("logo_background", "Automatic"))
                                                 if options.get("logo_background") in R.LOGO_BACKGROUNDS else 0))
        self.logo_background.setStyleSheet(combo_style())
        self.logo_background.setToolTip("Automatic puts a white logo on a dark panel, so it shows on the white page")
        form.addRow("Logo background", self.logo_background)
        form.addRow("Analyst", self.analyst)
        form.addRow("Prepared for", self.client)
        self.branding.toggled.connect(self.brand_box.setEnabled)
        self.brand_box.setEnabled(self.branding.isChecked())
        self.open_after = QCheckBox("Open the report when it is saved")
        self.open_after.setChecked(bool(options.get("open_after", True)))

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        layout.addWidget(heading)
        layout.addWidget(about)
        layout.addSpacing(4)
        tlp_row = QHBoxLayout()
        tlp_row.addWidget(QLabel("Sharing (TLP)"))
        tlp_row.addWidget(self.tlp)
        tlp_row.addStretch(1)
        layout.addLayout(tlp_row)
        layout.addWidget(self.tlp_meaning)
        layout.addWidget(self.history)
        layout.addSpacing(4)
        layout.addWidget(self.branding)
        layout.addWidget(self.brand_box)
        layout.addWidget(self.open_after)
        layout.addWidget(buttons)
        self.resize(560, 500)

    def _browse(self):
        path, _filter = QFileDialog.getOpenFileName(self, "Choose a logo", self.logo.text() or str(Path.home()),
                                                    "Images (*.png *.jpg *.jpeg *.svg *.gif *.webp)")
        if path:
            self.logo.setText(path)

    def options(self):
        return {"tlp": self.tlp.currentText(), "history": self.history.isChecked(),
                "branding": self.branding.isChecked(), "company": self.company.text().strip(),
                "website": self.website.text().strip(), "logo": self.logo.text().strip(),
                "logo_background": R.LOGO_BACKGROUNDS[self.logo_background.currentIndex()],
                "analyst": self.analyst.text().strip(), "client": self.client.text().strip(),
                "open_after": self.open_after.isChecked()}


class DetectionsTab(QWidget):
    def __init__(self, monitor, alert_monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.alert_monitor = alert_monitor
        self.filter_key = "open"
        self.selected = None
        self.investigate_window = None
        self.open_case = None  # set by the Threat Center: shows a case on the Cases tab

        # Filters and search
        self.filter_group = QButtonGroup(self)
        self.filter_buttons = {}
        filters = QHBoxLayout()
        filters.setSpacing(8)
        for key, text, _statuses in FILTERS:
            button = QPushButton(text)
            button.setObjectName("toggle")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, chosen=key: self._set_filter(chosen))
            self.filter_group.addButton(button)
            self.filter_buttons[key] = button
            filters.addWidget(button)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search detections and notes")
        self.search.textChanged.connect(lambda _text: self.refresh())
        filters.addWidget(self.search, 1)

        # Table
        self.model = RowTableModel(COLUMNS, tint_column=0, tint_field="status", tints=STATUS_TINTS, parent=self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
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
        for column, width in enumerate(COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)  # New first
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._show_selected())
        self.table.doubleClicked.connect(lambda *_: self._investigate())
        self.empty = QLabel("")
        self.empty.setObjectName("pageSub")

        # Detail
        detail = QFrame()
        detail.setObjectName("card")
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(20, 14, 20, 14)
        detail_layout.setSpacing(6)
        self.title = QLabel("Select a detection to triage it.")
        self.title.setObjectName("cardTitle")
        self.title.setWordWrap(True)
        self.meta = QLabel("")
        self.meta.setObjectName("pageSub")
        self.meta.setWordWrap(True)
        self.body = QLabel("")
        self.body.setWordWrap(True)
        self.body.setTextFormat(Qt.TextFormat.RichText)
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("Your notes: what you checked, what you found, what you did")
        self.notes.setMaximumHeight(90)
        self.notes.setStyleSheet("QPlainTextEdit { background: %(panel_alt)s; color: %(text)s; border: 1px solid "
                                 "%(line)s; border-radius: 6px; padding: 6px; }" % PALETTE)
        self.save_notes = self._button("Save notes")
        self.save_notes.clicked.connect(self._save_notes)
        self.history = QLabel("")
        self.history.setObjectName("pageSub")
        self.history.setWordWrap(True)
        self.history.setTextFormat(Qt.TextFormat.RichText)

        self.actions = {}
        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        for key, text, tip in (
                ("investigate", "Investigate", "The program's location, what started it, its connections and history."),
                (D.INVESTIGATING, "Investigating", "You are looking into it."),
                (D.CONFIRMED, "Confirm threat", "It is real: investigate it in a new or existing case."),
                ("case", "Open case", "Show the case this detection belongs to."),
                (D.FALSE_POSITIVE, "False positive...", "Not a threat: dismiss it once, or never flag it again."),
                (D.RESOLVED, "Resolved", "Dealt with. If it happens again it comes back as New."),
                ("reopen", "Reopen", "Back to New.")):
            button = self._button(text)
            button.setToolTip(tip)
            button.clicked.connect(lambda _checked=False, chosen=key: self._act(chosen))
            self.actions[key] = button
            action_row.addWidget(button)
        action_row.addStretch(1)
        notes_row = QHBoxLayout()
        notes_row.addWidget(self.notes, 1)
        notes_row.addWidget(self.save_notes, 0, Qt.AlignmentFlag.AlignTop)

        detail_layout.addWidget(self.title)
        detail_layout.addWidget(self.meta)
        detail_layout.addWidget(self.body)
        detail_layout.addLayout(action_row)
        detail_layout.addLayout(notes_row)
        detail_layout.addWidget(self.history)

        top = QWidget()
        top_layout = QVBoxLayout(top)
        top_layout.setContentsMargins(0, 0, 0, 0)
        top_layout.addWidget(self.table, 1)
        top_layout.addWidget(self.empty)
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.addWidget(top)
        splitter.addWidget(detail)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setChildrenCollapsible(False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(filters)
        layout.addWidget(splitter, 1)

        monitor.changed.connect(self._changed)
        self._set_filter("open")

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def _changed(self):
        if self.isVisible():
            self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _set_filter(self, key):
        self.filter_key = key
        for name, button in self.filter_buttons.items():
            button.setChecked(name == key)
        self.refresh()

    def refresh(self):
        store = self.monitor.store
        statuses = dict((key, statuses) for key, _text, statuses in FILTERS)[self.filter_key]
        words = self.search.text().strip().lower()
        rows = [row for row in store.rows(statuses) if not words or words in row["search"]]
        self.model.update(rows)
        counts = store.counts()
        open_count = sum(counts[s] for s in D.OPEN_STATUSES)
        for key, text, group in FILTERS:
            number = open_count if key == "open" else (sum(counts.values()) if key == "all" else counts[key])
            self.filter_buttons[key].setText("%s (%d)" % (text, number) if number else text)
        self.empty.setStyleSheet("")
        if store.error:
            self.empty.setText(store.error)
        elif not rows:
            self.empty.setText("Nothing here. Security alerts (threat-feed matches, exposed ports, new listeners and "
                               "the like) appear here as they happen, ready to triage."
                               if self.filter_key == "open" else "No detections match.")
        else:
            self.empty.setText("")
        self.empty.setVisible(bool(self.empty.text()))
        self._show_selected()

    def _selected_id(self):
        index = self.table.currentIndex()
        if not index.isValid():
            return None
        return self.model.row_at(self.proxy.mapToSource(index).row())["key"]

    def _show_selected(self):
        detection_id = self._selected_id()
        store = self.monitor.store
        item = store.items.get(detection_id) if detection_id else None
        for button in self.actions.values():
            button.setEnabled(item is not None)
        self.notes.setEnabled(item is not None)
        self.save_notes.setEnabled(item is not None)
        if item is None:
            self.selected = None
            self.actions["case"].setVisible(False)
            self.title.setText("Select a detection to triage it.")
            self.title.setStyleSheet("")
            self.meta.setText("")
            self.body.setText("")
            self.history.setText("")
            self.notes.setPlainText("")
            return
        if detection_id != self.selected:  # keep unsaved notes while the same detection stays selected
            self.notes.setPlainText(item["notes"])
        self.selected = detection_id
        colour = {"High": "bad", "Medium": "warn"}.get(item["severity"], "muted")
        self.title.setText("%s: %s" % (item["severity"], item["title"]))
        self.title.setStyleSheet("color: %s;" % PALETTE[colour])
        case_id = self.monitor.cases.case_for(detection_id)
        self.actions["case"].setVisible(case_id is not None)
        self.meta.setText("%s%s. Program: %s. First seen %s, last seen %s, %d time%s.%s" % (
            D.STATUS_TEXT[item["status"]], (" (%s)" % item["reason"]) if item["reason"] else "",
            item["program"] or "-", D.short_when(item["first_seen"]), D.short_when(item["last_seen"]), item["times"],
            "" if item["times"] == 1 else "s", " Happening now." if item["active"] else ""))
        self.body.setText("<p style='margin:0;'>%s</p><p style='margin:6px 0 0 0; color:%s;'>%s</p>" % (
            html.escape(item["detail"]), PALETTE["muted"], html.escape(item["advice"])))
        events = store.events(detection_id, 6)
        self.history.setText("<b>History:</b> " + " &nbsp;|&nbsp; ".join(
            "%s %s" % (html.escape(D.short_when(ts)), html.escape(what)) for ts, what in events) if events else "")
        status = item["status"]
        self.actions[D.INVESTIGATING].setEnabled(status in (D.NEW,))
        self.actions[D.CONFIRMED].setEnabled(status in (D.NEW, D.INVESTIGATING))
        self.actions[D.FALSE_POSITIVE].setEnabled(status in (D.NEW, D.INVESTIGATING, D.CONFIRMED))
        self.actions[D.RESOLVED].setEnabled(status in (D.INVESTIGATING, D.CONFIRMED))
        self.actions["reopen"].setEnabled(status in (D.FALSE_POSITIVE, D.RESOLVED, D.CONFIRMED))

    def _act(self, action):
        detection_id = self._selected_id()
        item = self.monitor.store.items.get(detection_id) if detection_id else None
        if item is None:
            return
        if action == "investigate":
            self._investigate()
        elif action == "case":
            case_id = self.monitor.cases.case_for(detection_id)
            if case_id is not None and self.open_case:
                self.open_case(case_id)
            return
        elif action == D.CONFIRMED:
            dialog = ConfirmDialog(item["title"], self.monitor.cases.open_cases(), self.window())
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            case_id, title = dialog.choice()
            case_id = self.monitor.confirm(detection_id, case_id, title)
            self.refresh()
            if case_id is not None and self.open_case:
                self.open_case(case_id)
            return
        elif action == D.FALSE_POSITIVE:
            dialog = FalsePositiveDialog("%s: %s" % (item["severity"], item["title"]), self.window())
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            reason = dialog.reason.text().strip()
            if dialog.never.isChecked():
                self.monitor.never_flag_again(detection_id, reason)
            else:
                self.monitor.set_status(detection_id, D.FALSE_POSITIVE, reason or "dismissed once")
        elif action == "reopen":
            self.monitor.set_status(detection_id, D.NEW, "reopened by you")
        else:
            self.monitor.set_status(detection_id, action)
        self.refresh()
        if action == D.RESOLVED and item["active"]:
            self.empty.setText("Marked Resolved, but it is still happening. If you are keeping it on purpose (such as "
                               "file sharing you use), Reopen it and choose False positive... > Never flag this again "
                               "instead, so it is recorded as accepted and stops alerting.")
            self.empty.setStyleSheet("color: %s;" % PALETTE["warn"])
            self.empty.setVisible(True)

    def _investigate(self, detection_id=None):
        detection_id = detection_id or self._selected_id()
        if detection_id is None:
            return
        if self.investigate_window is None:
            self.investigate_window = InvestigateDialog(self.alert_monitor, self.window())
        self.investigate_window.investigate(D.key_from_text(detection_id), self.monitor.store.alert_for(detection_id))

    def _save_notes(self):
        if self.selected:
            self.monitor.set_notes(self.selected, self.notes.toPlainText())
            self.refresh()


def logo_pixels(path, width=64):
    """(red, green, blue, alpha) of a small copy of an image, for report.is_light_logo. Empty if it cannot be read."""
    image = QImage(path)
    if image.isNull():
        return []
    image = image.scaledToWidth(width).convertToFormat(QImage.Format.Format_ARGB32)
    pixels = []
    for y in range(image.height()):
        for x in range(image.width()):
            colour = image.pixelColor(x, y)
            pixels.append((colour.red(), colour.green(), colour.blue(), colour.alpha()))
    return pixels


def combo_style():
    return ("QComboBox { background: %(panel_alt)s; color: %(text)s; border: 1px solid %(line)s; border-radius: 6px; "
            "padding: 4px 10px; min-width: 90px; } "
            "QComboBox:hover { border-color: %(accent)s; } "
            "QComboBox::drop-down { border: none; width: 20px; } "
            "QComboBox QAbstractItemView { background: %(panel_alt)s; color: %(text)s; border: 1px solid %(line)s; "
            "selection-background-color: %(accent)s; selection-color: %(bg)s; outline: none; }" % PALETTE)


def checklist_style():
    return ("QListWidget { background: %(panel_alt)s; color: %(text)s; border: 1px solid %(line)s; border-radius: 6px; "
            "padding: 4px; } "
            "QListWidget::item { padding: 5px 2px; } "
            "QListWidget::indicator { width: 16px; height: 16px; border: 2px solid %(muted)s; border-radius: 4px; "
            "background: %(panel)s; } "
            "QListWidget::indicator:hover { border-color: %(accent)s; } "
            "QListWidget::indicator:checked { background: %(ok)s; border-color: %(ok)s; }" % PALETTE)


def evidence_html(results, items, colours=None, intel=False):
    """The Evidence section: examined files and the case's indicators, with lookup links that open in the browser."""
    colours = colours or PALETTE
    level_colour = {"bad": colours["bad"], "warn": colours["warn"], "ok": colours["ok"]}
    link = "color:%s; text-decoration:none;" % colours["accent"]
    parts = []
    if results:
        for result in results:
            parts.append("<p style='margin:6px 0 2px 0;'><b>%s</b><br><span style='color:%s;'>Examined %s</span></p>"
                         % (html.escape(result.get("path", "")), colours["muted"],
                            html.escape(C.short_when(result.get("saved", "")))))
            facts = []
            if result.get("sha256"):
                facts.append("SHA-256 <span style='font-family:Consolas,monospace;'>%s</span> &nbsp;"
                             "<a style='%s' href='%s'>VirusTotal</a>"
                             % (result["sha256"], link, html.escape(E.lookup_links(
                                 {"type": "SHA-256", "value": result["sha256"]})[0][1])))
            if result.get("md5"):
                facts.append("MD5 <span style='font-family:Consolas,monospace;'>%s</span>" % result["md5"])
            if result.get("size") is not None and result.get("modified"):
                facts.append("%s, last changed %s" % (_size_text(result["size"]), html.escape(result["modified"])))
            for level, text in E.file_findings(result):
                facts.append("<span style='color:%s;'>%s %s</span>"
                             % (level_colour[level], {"bad": "&#9888;", "warn": "&#9888;", "ok": "&#10003;"}[level],
                                html.escape(text)))
            parts.append("<p style='margin:0 0 8px 12px;'>%s</p>" % "<br>".join(facts))
    else:
        parts.append("<p style='color:%s;'>No files examined yet. Press <b>Examine program file</b> while the "
                     "program is running: Tracewire works out its hashes, reads its digital signature, checks the "
                     "hash against ThreatFox and notes where it runs from. Nothing is uploaded.</p>" % colours["muted"])
    found = E.indicators(items, results)
    if found:
        rows = []
        for indicator in found:
            value = indicator["value"]
            links = " &nbsp; ".join("<a style='%s' href='%s'>%s</a>" % (link, html.escape(url), html.escape(site))
                                    for site, url in E.lookup_links(indicator))
            if intel and indicator["type"] in ("IP address", "Domain", "SHA-256", "MD5"):
                links = "<a style='%s' href='intel:%s'>Intel</a>%s" % (
                    link, html.escape(urllib.parse.quote(value, safe="")), (" &nbsp; " + links) if links else "")
            shown = value if len(value) <= 70 else value[:67] + "..."
            rows.append("<tr><td style='color:%s; padding-right:12px; white-space:nowrap;' valign='top'>%s</td>"
                        "<td style='padding-right:12px; font-family:Consolas,monospace;' valign='top'>%s</td>"
                        "<td valign='top'>%s</td></tr>"
                        % (colours["muted"], html.escape(indicator["type"]), html.escape(shown), links))
        parts.append("<p style='margin:10px 0 2px 0;'><b>Indicators</b> <span style='color:%s;'>(links open in your "
                     "browser; Tracewire sends nothing itself)</span></p><table cellspacing='0' cellpadding='2'>%s"
                     "</table>" % (colours["muted"], "".join(rows)))
    return "<div style='color:%s;'>%s</div>" % (colours["text"], "".join(parts))


def indicators_text(results, items):
    """The case's indicators as plain text, one per line, for copying into a report or a lookup site."""
    return "\n".join("%s\t%s" % (indicator["type"], indicator["value"]) for indicator in E.indicators(items, results))


def _size_text(size):
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return ("%d %s" % (size, unit)) if unit == "bytes" else ("%.1f %s" % (size, unit))
        size /= 1024.0
    return ""


class CasesTab(QWidget):
    """The case list, and the selected case: status, detections, evidence, summary, checklist, timeline and notes."""

    def __init__(self, monitor, investigate, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.investigate = investigate  # investigate(detection_id), from the Detections tab
        self.filter_key = "active"
        self.case_id = None
        self._loading = False

        # Filters
        self.filter_group = QButtonGroup(self)
        self.filter_buttons = {}
        filters = QHBoxLayout()
        filters.setSpacing(8)
        for key, text in (("active", "Open and contained"), (C.OPEN, "Open"), (C.CONTAINED, "Contained"),
                          (C.CLOSED, "Closed"), ("all", "All")):
            button = self._button(text)
            button.setCheckable(True)
            button.clicked.connect(lambda _checked=False, chosen=key: self._set_filter(chosen))
            self.filter_group.addButton(button)
            self.filter_buttons[key] = button
            filters.addWidget(button)
        filters.addStretch(1)

        # Case list
        self.model = RowTableModel(["Case", "Status", "Severity", "Title", "Detections", "Steps", "Updated"],
                                   tint_column=1, tint_field="status",
                                   tints={C.OPEN: "bad", C.CONTAINED: "warn", C.CLOSED: "ok"}, parent=self)
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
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
        self.table.horizontalHeader().setStretchLastSection(True)
        for column, width in enumerate((60, 95, 80, 260, 85, 60)):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._selected_changed())
        self.empty = QLabel("")
        self.empty.setObjectName("pageSub")
        self.empty.setWordWrap(True)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(self.table, 1)
        left_layout.addWidget(self.empty)

        # Case view
        view = QWidget()
        view_layout = QVBoxLayout(view)
        view_layout.setContentsMargins(16, 4, 8, 8)
        view_layout.setSpacing(6)
        self.heading = QLabel("Select a case, or confirm a detection to open one.")
        self.heading.setObjectName("cardTitle")
        self.heading.setWordWrap(True)
        self.meta = QLabel("")
        self.meta.setObjectName("pageSub")
        self.meta.setWordWrap(True)
        self.title_box = QLineEdit()
        rename = self._button("Rename")
        rename.clicked.connect(self._rename)
        title_row = QHBoxLayout()
        title_row.addWidget(self.title_box, 1)
        title_row.addWidget(rename)
        self.severity = QComboBox()
        self.severity.addItems(["High", "Medium", "Low"])
        self.severity.setStyleSheet(combo_style())
        self.severity.setCursor(Qt.CursorShape.PointingHandCursor)
        self.severity.currentTextChanged.connect(self._set_severity)
        self.status_buttons = {}
        status_row = QHBoxLayout()
        status_row.setSpacing(8)
        for key, text in ((C.OPEN, "Open"), (C.CONTAINED, "Contained"), (C.CLOSED, "Close case...")):
            button = self._button(text)
            button.clicked.connect(lambda _checked=False, chosen=key: self._set_status(chosen))
            self.status_buttons[key] = button
            status_row.addWidget(button)
        status_row.addStretch(1)
        status_row.addWidget(QLabel("Severity"))
        status_row.addWidget(self.severity)
        export = self._button("Export report...")
        export.setToolTip("Save this case as a report you can print, save as PDF, or send")
        export.clicked.connect(self._export_report)
        status_row.addWidget(export)
        self.report_note = QLabel("")
        self.report_note.setObjectName("pageSub")
        self.report_note.setWordWrap(True)
        self.report_note.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.linked = QListWidget()
        self.linked.setMaximumHeight(110)
        self.linked.itemDoubleClicked.connect(lambda item: self.investigate(item.data(Qt.ItemDataRole.UserRole)))
        investigate = self._button("Investigate selected detection")
        investigate.clicked.connect(self._investigate_linked)

        self.evidence = QTextBrowser()
        self.evidence.setOpenLinks(False)   # "Intel" opens the Intel lookup tab; other links open in the browser
        self.evidence.anchorClicked.connect(self._evidence_link)
        self.look_up = None                 # set by the Threat Center: look_up(text) opens Intel lookup
        self.evidence.setMinimumHeight(170)
        self.examine = self._button("Examine program file")
        self.examine.setToolTip("Works out the program file's SHA-256 and MD5 hashes, reads its digital signature, "
                                "checks the hash against ThreatFox and notes where it runs from. Nothing is uploaded.")
        self.examine.clicked.connect(self._examine)
        copy = self._button("Copy indicators")
        copy.setToolTip("Copies every indicator of this case (addresses, domains, ports, file path and hashes) as text")
        copy.clicked.connect(self._copy_indicators)
        self.evidence_status = QLabel("")
        self.evidence_status.setObjectName("pageSub")
        self.evidence_status.setWordWrap(True)
        evidence_row = QHBoxLayout()
        evidence_row.setSpacing(8)
        evidence_row.addWidget(self.examine)
        evidence_row.addWidget(copy)
        evidence_row.addWidget(self.evidence_status, 1)

        self.summary = QPlainTextEdit()
        self.summary.setPlaceholderText("Summary: what happened, what you found, what you decided")
        self.summary.setMaximumHeight(90)
        save_summary = self._button("Save summary")
        save_summary.clicked.connect(self._save_summary)

        self.checklist = QListWidget()
        self.checklist.setMinimumHeight(220)
        self.checklist.setWordWrap(True)               # long steps wrap instead of scrolling sideways
        self.checklist.setResizeMode(QListWidget.ResizeMode.Adjust)
        self.checklist.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.checklist.setTextElideMode(Qt.TextElideMode.ElideNone)
        self.checklist.itemChanged.connect(self._check_changed)
        self.new_step = QLineEdit()
        self.new_step.setPlaceholderText("Add your own step")
        self.new_step.returnPressed.connect(self._add_step)
        add_step = self._button("Add step")
        add_step.clicked.connect(self._add_step)
        step_row = QHBoxLayout()
        step_row.addWidget(self.new_step, 1)
        step_row.addWidget(add_step)

        self.timeline = QTextBrowser()
        self.timeline.setMinimumHeight(180)
        self.with_history = QCheckBox("Include the programs' past connections from History")
        self.with_history.setChecked(True)
        self.with_history.toggled.connect(lambda _on: self._show_case())
        self.note_box = QLineEdit()
        self.note_box.setPlaceholderText("Add a note to the timeline: what you checked, found or did")
        self.note_box.returnPressed.connect(self._add_note)
        add_note = self._button("Add note")
        add_note.clicked.connect(self._add_note)
        note_row = QHBoxLayout()
        note_row.addWidget(self.note_box, 1)
        note_row.addWidget(add_note)

        style = ("QPlainTextEdit, QTextBrowser, QListWidget { background: %(panel_alt)s; color: %(text)s; "
                 "border: 1px solid %(line)s; border-radius: 6px; padding: 4px; }" % PALETTE)
        for widget in (self.summary, self.timeline, self.linked, self.evidence):
            widget.setStyleSheet(style)
        self.checklist.setStyleSheet(checklist_style())

        self.details = QWidget()
        details_layout = QVBoxLayout(self.details)
        details_layout.setContentsMargins(0, 0, 0, 0)
        details_layout.setSpacing(6)
        details_layout.addLayout(title_row)
        details_layout.addLayout(status_row)
        for title, widgets in (("Detections in this case", (self.linked, investigate)),
                               ("Evidence", (self.evidence, evidence_row)),
                               ("Summary", (self.summary, save_summary)),
                               ("Response checklist", (self.checklist,)),
                               (None, (step_row,)),
                               ("Timeline", (self.with_history, self.timeline)),
                               (None, (note_row,))):
            if title:
                label = QLabel(title)
                label.setObjectName("cardTitle")
                details_layout.addSpacing(6)
                details_layout.addWidget(label)
            for widget in widgets:
                if isinstance(widget, QHBoxLayout):
                    details_layout.addLayout(widget)
                elif isinstance(widget, QPushButton):
                    details_layout.addWidget(widget, 0, Qt.AlignmentFlag.AlignLeft)
                else:
                    details_layout.addWidget(widget)
        view_layout.addWidget(self.heading)
        view_layout.addWidget(self.meta)
        view_layout.addWidget(self.report_note)
        view_layout.addWidget(self.details)
        view_layout.addStretch(1)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(view)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(scroll)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([600, 640])   # room for the case list's columns as well as the case itself
        left.setMinimumWidth(380)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(filters)
        layout.addWidget(splitter, 1)

        monitor.changed.connect(self._changed)
        self._set_filter("active")

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def _changed(self):
        if self.isVisible():
            self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _set_filter(self, key):
        self.filter_key = key
        for name, button in self.filter_buttons.items():
            button.setChecked(name == key)
        self.refresh()

    def refresh(self):
        store = self.monitor.cases
        statuses = {"active": (C.OPEN, C.CONTAINED), "all": None}.get(self.filter_key, (self.filter_key,))
        rows = store.rows(statuses)
        self.model.update(rows)
        counts = store.counts()
        for key, button in self.filter_buttons.items():
            base = button.text().split(" (")[0]
            number = {"active": counts[C.OPEN] + counts[C.CONTAINED], "all": sum(counts.values())}.get(key, counts.get(key, 0))
            button.setText("%s (%d)" % (base, number) if number else base)
        self.empty.setText(store.error or ("" if rows else "No cases here yet. On the Detections tab, select a "
                                                           "detection and press Confirm threat to open one."))
        self.empty.setVisible(bool(self.empty.text()))
        if self.case_id is not None:
            self._select_row(self.case_id)
        self._show_case()

    def select(self, case_id):
        """Show one case (used when a detection is confirmed, or Open case is pressed)."""
        self.case_id = case_id
        if self.filter_key not in ("all",):
            case = self.monitor.cases.get(case_id)
            if case and case["status"] == C.CLOSED and self.filter_key != C.CLOSED:
                self.filter_key = "all"
        self._set_filter(self.filter_key)

    def _select_row(self, case_id):
        for row in range(self.proxy.rowCount()):
            index = self.proxy.index(row, 0)
            if self.model.row_at(self.proxy.mapToSource(index).row())["key"] == case_id:
                if self.table.currentIndex().row() != row:
                    self.table.selectionModel().blockSignals(True)
                    self.table.setCurrentIndex(index)
                    self.table.selectionModel().blockSignals(False)
                return

    def _selected_changed(self):
        self.report_note.setText("")
        index = self.table.currentIndex()
        self.case_id = self.model.row_at(self.proxy.mapToSource(index).row())["key"] if index.isValid() else None
        self._show_case()

    def _show_case(self):
        case = self.monitor.cases.get(self.case_id) if self.case_id is not None else None
        self.details.setVisible(case is not None)
        if case is None:
            self.heading.setText("Select a case, or confirm a detection to open one.")
            self.heading.setStyleSheet("")
            self.meta.setText("")
            return
        self._loading = True
        colour = {C.OPEN: "bad", C.CONTAINED: "warn", C.CLOSED: "ok"}[case["status"]]
        self.heading.setText("Case #%d: %s" % (case["id"], case["title"]))
        self.heading.setStyleSheet("color: %s;" % PALETTE[colour])
        done = sum(1 for step in case["checklist"] if step["done"])
        self.meta.setText("%s%s. Opened %s, updated %s. %d detection%s, %d of %d steps done." % (
            C.STATUS_TEXT[case["status"]], (": %s" % case["outcome"]) if case["outcome"] else "",
            C.short_when(case["created"]), C.short_when(case["updated"]), len(case["detections"]),
            "" if len(case["detections"]) == 1 else "s", done, len(case["checklist"])))
        if not self.title_box.hasFocus():
            self.title_box.setText(case["title"])
        self.severity.setCurrentText(case["severity"])
        for key, button in self.status_buttons.items():
            button.setEnabled(case["status"] != key)

        self.linked.clear()
        for detection_id in case["detections"]:
            item = self.monitor.store.items.get(detection_id)
            text = ("%s: %s (%s)%s" % (item["severity"], item["title"], item["program"] or "-",
                                       "  - happening now" if item["active"] else "")) if item else detection_id
            entry = QListWidgetItem(text)
            entry.setData(Qt.ItemDataRole.UserRole, detection_id)
            self.linked.addItem(entry)

        if not self.summary.hasFocus():
            self.summary.setPlainText(case["summary"])

        self.checklist.clear()
        for step in case["checklist"]:
            entry = QListWidgetItem(step["item"] + ("   (done %s)" % C.short_when(step["done_at"]) if step["done"] else ""))
            entry.setFlags(entry.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            entry.setCheckState(Qt.CheckState.Checked if step["done"] else Qt.CheckState.Unchecked)
            entry.setData(Qt.ItemDataRole.UserRole, step["position"])
            self.checklist.addItem(entry)

        results = self.monitor.cases.evidence(case["id"])
        detections = self.monitor.case_detections(case["id"])
        scroll = self.evidence.verticalScrollBar().value()
        self.evidence.setHtml(evidence_html(results, detections, intel=self.look_up is not None))
        self.evidence.verticalScrollBar().setValue(scroll)
        busy = case["id"] in self.monitor.gathering
        self.examine.setEnabled(not busy)
        self.examine.setText("Examining..." if busy else ("Examine again" if results else "Examine program file"))
        last = self.monitor.last_evidence_message
        self.evidence_status.setText("" if busy or not last or last[0] != case["id"] else last[1])

        extra = []
        if self.with_history.isChecked():
            extra = E.history_entries(self.monitor.history, self.monitor.case_programs(case["id"]), self.monitor.names,
                                      limit=25)
        lines = []
        for ts, source, text in C.timeline(self.monitor.cases, self.monitor.store, case["id"], extra):
            lines.append("<tr><td style='color:%s; padding-right:12px; white-space:nowrap;' valign='top'>%s</td>"
                         "<td style='color:%s; padding-right:12px;' valign='top'>%s</td><td>%s</td></tr>"
                         % (PALETTE["muted"], html.escape(C.short_when(ts)),
                            PALETTE["muted"] if source.startswith("History") else PALETTE["accent"],
                            html.escape(source[:40]), html.escape(text)))
        self.timeline.setHtml("<table cellspacing='0' cellpadding='2' style='color:%s;'>%s</table>"
                              % (PALETTE["text"], "".join(lines)))
        self.timeline.verticalScrollBar().setValue(self.timeline.verticalScrollBar().maximum())
        self._loading = False

    # ---- editing ----

    def _changed_case(self):
        self.monitor.case_changed()
        self.refresh()

    def _rename(self):
        if self.case_id is not None and self.monitor.cases.set_title(self.case_id, self.title_box.text()):
            self._changed_case()

    def _set_severity(self, severity):
        if self._loading or self.case_id is None:
            return
        self.monitor.cases.set_severity(self.case_id, severity)
        self._changed_case()

    def _set_status(self, status):
        if self.case_id is None:
            return
        outcome = ""
        if status == C.CLOSED:
            dialog = CloseCaseDialog(self.heading.text(), self.window())
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            outcome = dialog.outcome.currentText()
            if dialog.note.text().strip():
                self.monitor.cases.add_note(self.case_id, dialog.note.text())
        self.monitor.cases.set_status(self.case_id, status, outcome)
        self._changed_case()

    def _investigate_linked(self):
        item = self.linked.currentItem() or (self.linked.item(0) if self.linked.count() else None)
        if item is not None:
            self.investigate(item.data(Qt.ItemDataRole.UserRole))

    def _save_summary(self):
        if self.case_id is not None and self.monitor.cases.set_summary(self.case_id, self.summary.toPlainText()):
            self._changed_case()

    def _check_changed(self, item):
        if self._loading or self.case_id is None:
            return
        position = item.data(Qt.ItemDataRole.UserRole)
        if self.monitor.cases.set_check(self.case_id, position, item.checkState() == Qt.CheckState.Checked):
            QTimer.singleShot(0, self._changed_case)  # not while Qt is still delivering the click

    def _add_step(self):
        if self.case_id is not None and self.monitor.cases.add_check(self.case_id, self.new_step.text()):
            self.new_step.clear()
            self._changed_case()

    def _evidence_link(self, url):
        if url.scheme() == "intel":
            if self.look_up is not None:
                self.look_up(urllib.parse.unquote(url.path() or url.toString()[6:]))
        else:
            QDesktopServices.openUrl(url)   # only when clicked

    def _export_report(self):
        if self.case_id is None:
            return
        case = self.monitor.cases.get(self.case_id)
        if case is None:
            return
        settings = Settings()
        saved = settings.get(REPORT_SETTINGS, {})
        dialog = ReportDialog(self.heading.text(), saved if isinstance(saved, dict) else {}, self.window())
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        options = dialog.options()
        settings.set(REPORT_SETTINGS, {key: value for key, value in options.items() if key != "client"})
        folder = Path(saved.get("folder") or "") if isinstance(saved, dict) and saved.get("folder") else Path.home() / "Documents"
        path, _filter = QFileDialog.getSaveFileName(self, "Save case report", str(folder / R.file_name(case)),
                                                    "Web page (*.html)")
        if not path:
            return
        if not path.lower().endswith((".html", ".htm")):
            path += ".html"
        page = self.build_report(case, options)
        try:
            Path(path).write_text(page, encoding="utf-8")
        except OSError as problem:
            self.report_note.setText("The report could not be saved: %s" % problem)
            return
        settings.set(REPORT_SETTINGS, {**{key: value for key, value in options.items() if key != "client"},
                                       "folder": str(Path(path).parent)})
        if options.get("branding") and options.get("logo") and not R.logo_data_uri(options["logo"]):
            extra = " The logo was left out: it must be a PNG, JPG, GIF, SVG or WebP image of 1 MB or less."
        else:
            extra = ""
        self.monitor.cases.add_note(self.case_id, "Report exported (%s): %s" % (options["tlp"], Path(path).name))
        self._changed_case()
        self.report_note.setText("Report saved: %s%s" % (path, extra))
        if options.get("open_after"):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def build_report(self, case, options):
        detections = self.monitor.case_detections(case["id"])
        results = self.monitor.cases.evidence(case["id"])
        extra = []
        if options.get("history", True):
            extra = E.history_entries(self.monitor.history, self.monitor.case_programs(case["id"]), self.monitor.names,
                                      limit=40)
        entries = C.timeline(self.monitor.cases, self.monitor.store, case["id"], extra)
        store = getattr(self.monitor.threat_monitor, "store", None)
        credits = threatfeeds.credits(store) if store is not None and R.used_feeds(detections, results) else []
        options = dict(options)
        background = options.get("logo_background", "Automatic")
        if options.get("branding") and options.get("logo"):
            options["logo_plate"] = background == "Dark" or (
                background == "Automatic" and R.is_light_logo(logo_pixels(options["logo"])))
        return R.build(case, detections, results, entries, options, credits)

    def _examine(self):
        if self.case_id is not None and self.monitor.gather_evidence(self.case_id):
            self.evidence_status.setText("")
            self._show_case()

    def _copy_indicators(self):
        if self.case_id is None:
            return
        text = indicators_text(self.monitor.cases.evidence(self.case_id), self.monitor.case_detections(self.case_id))
        QGuiApplication.clipboard().setText(text)
        self.evidence_status.setText("Indicators copied." if text else "This case has no indicators yet.")

    def _add_note(self):
        if self.case_id is not None and self.monitor.cases.add_note(self.case_id, self.note_box.text()):
            self.note_box.clear()
            self._changed_case()


class ThreatCenterPage(QWidget):
    def __init__(self, detection_monitor, threat_monitor, alert_monitor, vuln_monitor=None, news_monitor=None,
                 parent=None):
        super().__init__(parent)
        heading = QLabel("Threat Center")
        heading.setObjectName("pageTitle")
        sub = QLabel("Detect, triage and investigate threats, with feeds, vulnerabilities and news alongside")
        sub.setObjectName("pageSub")

        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(tab_style())
        self.tabs.setDocumentMode(True)
        self.detections = DetectionsTab(detection_monitor, alert_monitor)
        from .threat_overview_page import OverviewTab
        self.overview = OverviewTab(detection_monitor, threat_monitor, alert_monitor, vuln_monitor, news_monitor,
                                    go=self.go_to, look_up=self.look_up)
        self.tabs.addTab(self.overview, "Overview")
        self.tabs.addTab(self.detections, "Detections")
        self.cases = CasesTab(detection_monitor, self.detections._investigate)
        self.tabs.addTab(self.cases, "Cases")
        self.intel = IntelTab(detection_monitor, threat_monitor, alert_monitor)
        self.tabs.addTab(self.intel, "Intel lookup")
        self.cases.look_up = self.look_up
        self.tabs.addTab(ThreatsPage(threat_monitor, embedded=True), "Feeds")
        if vuln_monitor is not None:
            from .vuln_page import VulnerabilitiesTab
            self.vulns = VulnerabilitiesTab(vuln_monitor, look_up=self.look_up)
            self.tabs.addTab(self.vulns, "Vulnerabilities")
            self.intel.vulns = vuln_monitor.store     # CVE lookups use the KEV and EPSS lists
            self.intel.vuln_monitor = vuln_monitor
        else:
            self.tabs.addTab(ComingTab("Vulnerabilities"), "Vulnerabilities")
        self.news = None              # set before the tab exists: it reports its unread count while being built
        if news_monitor is not None:
            from .news_page import NewsTab
            news = NewsTab(news_monitor, look_up=self.look_up, on_count=self._news_count)
            self.tabs.addTab(news, "Threat News")
            self.news = news
            news.refresh()            # now the count can reach the tab
        else:
            self.news = None
            self.tabs.addTab(ComingTab("Threat News"), "Threat News")
        self.tabs.setCurrentWidget(self.overview)
        self.detections.open_case = self.show_case

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(8)
        layout.addWidget(self.tabs, 1)

    def look_up(self, text):
        """Open Intel lookup with something to check (from a case's indicators)."""
        self.tabs.setCurrentWidget(self.intel)
        self.intel.look_up_text(text)

    def _news_count(self, unread):
        """Unread NCSC stories and stories about this PC, on the Threat News tab."""
        if getattr(self, "news", None) is not None:
            self.tabs.setTabText(self.tabs.indexOf(self.news), "Threat News" if not unread else
                                 "Threat News (%s)" % (unread if unread < 100 else "99+"))

    def go_to(self, name):
        """Open the tab whose label starts with name ("Threat News (3)" counts as "Threat News")."""
        for index in range(self.tabs.count()):
            if self.tabs.tabText(index).startswith(name):
                self.tabs.setCurrentIndex(index)
                return

    def show_news(self):
        if self.news is not None:
            self.tabs.setCurrentWidget(self.news)

    def show_case(self, case_id):
        self.tabs.setCurrentWidget(self.cases)
        self.cases.select(case_id)
