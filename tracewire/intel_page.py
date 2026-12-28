"""The Threat Center's Intel lookup tab: paste an indicator, or a whole report, email or log, and see what Tracewire
knows about every IP address, domain, URL, file hash and CVE in it (see intel.py), with links to check each one
elsewhere. Nothing is sent anywhere unless you click a link or press Reverse DNS."""

import html
import threading
from pathlib import Path

from PySide6.QtCore import QObject, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSplitter,
    QTableView,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import intel as I
from .table_model import RowTableModel
from .theme import PALETTE

VERDICT_TINTS = {I.MALICIOUS: "bad", I.EXPLOITED: "bad", I.SEEN: "warn", I.CLEAN: "ok", I.INFO: "faint"}
VERDICT_ORDER = {I.MALICIOUS: 0, I.EXPLOITED: 0, I.SEEN: 1, I.INFO: 2, I.CLEAN: 3}
MAX_FILE_BYTES = 5 * 1024 * 1024


class _Input(QPlainTextEdit):
    """The paste box: Ctrl+Enter looks up (Enter alone still starts a new line)."""
    submitted = Signal()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and \
                event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.submitted.emit()
            return
        super().keyPressEvent(event)


class _Signals(QObject):
    reverse_done = Signal(str, list)   # address, names (from a background thread)


class AddToCaseDialog(QDialog):
    """Which lookups go into which open case's timeline."""

    def __init__(self, open_cases, selected_text, flagged_count, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add to case")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; }" % PALETTE)
        self.only_selected = QRadioButton("Only the selected indicator: %s" % selected_text)
        self.flagged = QRadioButton("Every indicator flagged Malicious or Seen here (%d)" % flagged_count)
        self.only_selected.setChecked(True)
        self.flagged.setEnabled(flagged_count > 0)
        label = QLabel("Add to the timeline of:")
        self.case = QComboBox()
        for case_id, title in open_cases:
            self.case.addItem("Case #%d: %s" % (case_id, title), case_id)
        from .threat_center_page import combo_style
        self.case.setStyleSheet(combo_style())
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        for widget in (self.only_selected, self.flagged, label, self.case, buttons):
            layout.addWidget(widget)
        self.resize(520, 210)


class IntelTab(QWidget):
    def __init__(self, detection_monitor, threat_monitor, alert_monitor, parent=None):
        super().__init__(parent)
        self.detection_monitor = detection_monitor
        self.threat_monitor = threat_monitor
        self.alert_monitor = alert_monitor
        self.results = {}        # (type, value) -> check result
        self.reverse = {}        # address -> names from Reverse DNS
        self.selected = None
        self.vulns = None        # set by the Threat Center: the vulnerability store, for CVE lookups
        self.vuln_monitor = None
        self.log = I.LookupLog()
        self.signals = _Signals()
        self.signals.reverse_done.connect(self._reverse_done)
        self.geo = None
        try:
            from .geoip import GeoCache
            self.geo = GeoCache()   # saved answers only: a lookup here never sends an address anywhere
        except Exception:
            self.geo = None

        # Input
        self.input = _Input()
        self.input.submitted.connect(self.lookup)
        self.input.setPlaceholderText("Paste an IP address, domain, URL, file hash or CVE number, or a whole threat "
                                      "report, email or log: every indicator in it is found (hxxp:// and [.] "
                                      "are understood). Ctrl+Enter to look up.")
        self.input.setMaximumHeight(96)
        look = self._button("Look up")
        look.clicked.connect(self.lookup)
        load = self._button("Open file...")
        load.setToolTip("Find the indicators in a text, CSV or log file")
        load.clicked.connect(self._open_file)
        clear = self._button("Clear")
        clear.clicked.connect(self._clear)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.status.setWordWrap(True)
        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        for button in (look, load, clear):
            buttons.addWidget(button)
        buttons.addWidget(self.status, 1)

        # Results table
        self.model = RowTableModel(["Verdict", "Type", "Indicator", "Summary"], tint_column=0, tint_field="status",
                                   tints=VERDICT_TINTS, parent=self)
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
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.horizontalHeader().setStretchLastSection(True)
        for column, width in enumerate((95, 90, 260)):
            self.table.setColumnWidth(column, width)
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._selected_changed())

        recent_title = QLabel("Recent lookups (double-click to look up again)")
        recent_title.setObjectName("pageSub")
        self.recent = QListWidget()
        self.recent.setMaximumHeight(150)
        self.recent.itemDoubleClicked.connect(self._recent_again)
        clear_recent = self._button("Clear recent")
        clear_recent.clicked.connect(self._clear_recent)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(6)
        left_layout.addWidget(self.table, 1)
        recent_row = QHBoxLayout()
        recent_row.addWidget(recent_title, 1)
        recent_row.addWidget(clear_recent)
        left_layout.addLayout(recent_row)
        left_layout.addWidget(self.recent)

        # Details
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)   # lookup links open in the browser, only when clicked
        self.reverse_button = self._button("Reverse DNS")
        self.reverse_button.setToolTip("Asks your DNS server which name this address has. The address's owner may "
                                       "see that the question was asked, so it only runs when you press this.")
        self.reverse_button.clicked.connect(self._reverse_dns)
        copy_one = self._button("Copy (defanged)")
        copy_one.setToolTip("Copies the indicator in a safe-to-share form (1.2.3[.]4, hxxps://)")
        copy_one.clicked.connect(self._copy_one)
        copy_all = self._button("Copy all (defanged)")
        copy_all.setToolTip("Copies every indicator found, with its verdict, as text you can paste into a report")
        copy_all.clicked.connect(self._copy_all)
        add_case = self._button("Add to case...")
        add_case.setToolTip("Adds the lookup results to the timeline of an open case")
        add_case.clicked.connect(self._add_to_case)
        actions = QHBoxLayout()
        actions.setSpacing(8)
        for button in (self.reverse_button, copy_one, copy_all, add_case):
            actions.addWidget(button)
        actions.addStretch(1)
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(12, 0, 0, 0)
        right_layout.setSpacing(6)
        right_layout.addWidget(self.detail, 1)
        right_layout.addLayout(actions)

        style = ("QPlainTextEdit, QTextBrowser, QListWidget { background: %(panel_alt)s; color: %(text)s; "
                 "border: 1px solid %(line)s; border-radius: 6px; padding: 4px; }" % PALETTE)
        for widget in (self.input, self.detail, self.recent):
            widget.setStyleSheet(style)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([620, 600])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(self.input)
        layout.addLayout(buttons)
        layout.addWidget(splitter, 1)
        self._show_detail()
        self._fill_recent()

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def showEvent(self, event):
        super().showEvent(event)
        self._fill_recent()

    # ---- looking up ----

    def context(self):
        return I.Context(matcher=getattr(self.threat_monitor, "matcher", None),
                         rows=list(getattr(self.alert_monitor, "rows", []) or []),
                         history=getattr(self.threat_monitor, "history", None),
                         dns=getattr(self.threat_monitor, "dns", None),
                         detections=self.detection_monitor.store, cases=self.detection_monitor.cases, geo=self.geo,
                         vulns=self.vulns, applies=getattr(self.vuln_monitor, "applies", None))

    def look_up_text(self, text):
        """Look up something sent from elsewhere in the app (for example a case indicator)."""
        self.input.setPlainText(text)
        self.lookup()

    def lookup(self):
        text = self.input.toPlainText()
        single = I.classify(text)
        indicators, more = ([single], False) if single else I.extract(text)
        if not indicators:
            self.status.setText("No IP addresses, domains, URLs, hashes or CVE numbers found in that text.")
            return
        context = self.context()
        self.results = {}
        for indicator in indicators:
            result = I.check(indicator, context)
            self.results[(indicator["type"], indicator["value"])] = result
            self.log.add(result)
        counts = {}
        for result in self.results.values():
            counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
        parts = ["%d %s" % (counts[v], v.lower()) for v in (I.MALICIOUS, I.EXPLOITED, I.SEEN, I.CLEAN, I.INFO)
                 if counts.get(v)]
        self.status.setText("%d indicator%s: %s.%s" % (
            len(indicators), "" if len(indicators) == 1 else "s", ", ".join(parts),
            " Only the first %d were looked up." % I.MAX_INDICATORS if more else ""))
        self._fill_table()
        self._fill_recent()
        worst = min(self.results.values(), key=lambda r: VERDICT_ORDER.get(r["verdict"], 9))
        self.selected = (worst["indicator"]["type"], worst["indicator"]["value"])
        self._select(self.selected)
        self._show_detail()

    def _fill_table(self):
        rows = []
        for key, result in self.results.items():
            indicator = result["indicator"]
            value = indicator["value"]
            shown = value if len(value) <= 90 else value[:87] + "..."
            cells = [result["verdict"], indicator["type"], shown, result["summary"]]
            rows.append({"key": key, "cells": cells, "status": result["verdict"],
                         "sort": [VERDICT_ORDER.get(result["verdict"], 9), indicator["type"], value.lower(),
                                  result["summary"].lower()],
                         "search": " ".join(cells).lower()})
        self.model.update(rows)
        self.table.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def _select(self, key):
        for row in range(self.proxy.rowCount()):
            index = self.proxy.index(row, 0)
            if self.model.row_at(self.proxy.mapToSource(index).row())["key"] == key:
                self.table.selectionModel().blockSignals(True)
                self.table.setCurrentIndex(index)
                self.table.selectionModel().blockSignals(False)
                return

    def _selected_changed(self):
        index = self.table.currentIndex()
        self.selected = self.model.row_at(self.proxy.mapToSource(index).row())["key"] if index.isValid() else None
        self._show_detail()

    def _show_detail(self):
        result = self.results.get(self.selected) if self.selected else None
        self.reverse_button.setEnabled(bool(result) and result["indicator"]["type"] == I.IP
                                       and not I.ip_kind(result["indicator"]["value"]))
        if result is None:
            self.detail.setHtml(
                "<div style='color:%s;'><p><b>Intel lookup</b></p><p>Checks indicators against everything Tracewire "
                "knows: the threat feeds, live connections, saved History, the DNS cache, detections and evidence in "
                "cases. Nothing is sent anywhere: the links below a result open other sites in your browser only when "
                "you click them.</p><p>Try pasting an alert email or an NCSC advisory: every indicator in it is found "
                "and checked at once.</p></div>" % PALETTE["muted"])
            return
        indicator = result["indicator"]
        colour = {"bad": PALETTE["bad"], "warn": PALETTE["warn"], "ok": PALETTE["ok"], "info": PALETTE["text"]}
        verdict_colour = PALETTE[VERDICT_TINTS.get(result["verdict"], "text")]
        parts = ["<p style='margin:0;'><span style='color:%s; font-weight:600;'>%s</span> &nbsp;<span style='color:%s;'>"
                 "%s</span></p>" % (verdict_colour, html.escape(result["verdict"]), PALETTE["muted"],
                                    html.escape(indicator["type"])),
                 "<p style='font-family:Consolas,monospace; font-size:11pt; margin:4px 0 8px 0;'>%s</p>"
                 % html.escape(indicator["value"])]
        for level, text in result["findings"]:
            parts.append("<p style='margin:3px 0; color:%s;'>%s %s</p>" % (
                colour.get(level, PALETTE["text"]),
                {"bad": "&#9888;", "warn": "&#9679;", "ok": "&#10003;", "info": "&#8226;"}.get(level, "&#8226;"),
                html.escape(text)))
        if indicator["type"] == I.IP and indicator["value"] in self.reverse:
            names = self.reverse[indicator["value"]]
            parts.append("<p style='margin:3px 0;'>&#8226; Reverse DNS: %s</p>" % html.escape(
                ", ".join(names) if names else "no name registered for this address"))
        site_links = I.links(indicator)
        if site_links:
            parts.append("<p style='margin:12px 0 4px 0; color:%s;'>Look it up elsewhere (opens in your browser):</p>"
                         % PALETTE["muted"])
            parts.append("<p style='margin:0; line-height:160%%;'>%s</p>" % " &nbsp;&middot;&nbsp; ".join(
                "<a style='color:%s; text-decoration:none;' href='%s'>%s</a>" % (PALETTE["accent"], html.escape(url),
                                                                                 html.escape(site))
                for site, url in site_links))
        parts.append("<p style='margin:12px 0 0 0; color:%s;'>Safe to share: <span style='font-family:Consolas,"
                     "monospace;'>%s</span></p>" % (PALETTE["muted"], html.escape(I.defang(indicator))))
        self.detail.setHtml("<div style='color:%s;'>%s</div>" % (PALETTE["text"], "".join(parts)))

    # ---- recent ----

    def _fill_recent(self):
        self.recent.clear()
        for entry in self.log.recent(50):
            item = QListWidgetItem("%s   %s   %s: %s" % (I._short(entry["ts"]), entry["verdict"], entry["type"],
                                                         entry["value"]))
            item.setData(Qt.ItemDataRole.UserRole, entry["value"])
            tint = VERDICT_TINTS.get(entry["verdict"])
            if tint:
                item.setForeground(QColor(PALETTE[tint]))
            self.recent.addItem(item)

    def _recent_again(self, item):
        self.look_up_text(item.data(Qt.ItemDataRole.UserRole))

    def _clear_recent(self):
        self.log.clear()
        self._fill_recent()

    # ---- actions ----

    def _open_file(self):
        path, _filter = QFileDialog.getOpenFileName(self, "Find indicators in a file", str(Path.home()),
                                                    "Text files (*.txt *.csv *.log *.json *.eml *.md *.html *.htm);;"
                                                    "All files (*)")
        if not path:
            return
        try:
            if Path(path).stat().st_size > MAX_FILE_BYTES:
                self.status.setText("That file is over 5 MB. Paste the part you need instead.")
                return
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as problem:
            self.status.setText("The file could not be read: %s" % problem)
            return
        self.input.setPlainText(text)
        self.lookup()

    def _clear(self):
        self.input.clear()
        self.results = {}
        self.selected = None
        self.model.update([])
        self.status.setText("")
        self._show_detail()

    def _reverse_dns(self):
        result = self.results.get(self.selected) if self.selected else None
        if not result or result["indicator"]["type"] != I.IP:
            return
        address = result["indicator"]["value"]
        self.reverse_button.setEnabled(False)
        self.status.setText("Asking for the name of %s..." % address)

        def work():
            self.signals.reverse_done.emit(address, I.reverse_dns(address))

        threading.Thread(target=work, daemon=True).start()

    def _reverse_done(self, address, names):
        self.reverse[address] = names
        self.status.setText("Reverse DNS for %s: %s" % (address, ", ".join(names) if names else "no name registered"))
        self._show_detail()

    def _copy_one(self):
        result = self.results.get(self.selected) if self.selected else None
        if result:
            QGuiApplication.clipboard().setText(I.defang(result["indicator"]))
            self.status.setText("Copied %s." % I.defang(result["indicator"]))

    def _copy_all(self):
        if not self.results:
            return
        ordered = sorted(self.results.values(), key=lambda r: (VERDICT_ORDER.get(r["verdict"], 9), r["indicator"]["type"]))
        text = "\n".join("%s\t%s\t%s\t%s" % (r["verdict"], r["indicator"]["type"], I.defang(r["indicator"]),
                                              r["summary"]) for r in ordered)
        QGuiApplication.clipboard().setText(text)
        self.status.setText("Copied %d indicators (defanged, one per line)." % len(ordered))

    def _add_to_case(self):
        if not self.results:
            self.status.setText("Look something up first.")
            return
        open_cases = self.detection_monitor.cases.open_cases()
        if not open_cases:
            self.status.setText("There are no open cases. Confirm a detection on the Detections tab to open one.")
            return
        selected = self.results.get(self.selected) or min(self.results.values(),
                                                          key=lambda r: VERDICT_ORDER.get(r["verdict"], 9))
        flagged = sorted((r for r in self.results.values() if r["verdict"] in (I.MALICIOUS, I.SEEN)),
                         key=lambda r: VERDICT_ORDER.get(r["verdict"], 9))
        dialog = AddToCaseDialog(open_cases, I.defang(selected["indicator"]), len(flagged), self.window())
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        chosen = flagged if dialog.flagged.isChecked() else [selected]
        case_id = dialog.case.currentData()
        for result in chosen:
            self.detection_monitor.cases.add_note(case_id, I.note_text(result))
        self.detection_monitor.case_changed()
        self.status.setText("Added %d lookup%s to case #%d." % (len(chosen), "" if len(chosen) == 1 else "s", case_id))
