"""The Threat Center's Threat News tab: NCSC first, then CISA, vendors and security news, with the stories about your
software or an exploited flaw on this PC picked out. Only headlines and short summaries are shown; the full story
opens on the publisher's site."""

import html
import urllib.parse
from datetime import datetime, timezone

from PySide6.QtCore import QSortFilterProxyModel, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import news as N
from .table_model import RowTableModel
from .theme import PALETTE

ALL, MINE, STARRED = "All stories", "About my software and flaws", "Starred"
VIEWS = (ALL, N.UK, N.GOV, N.VENDOR, N.PRESS, MINE, STARRED)
COLUMNS = ["", "Published", "Source", "Headline"]
TINTS = {"bad": "bad", "warn": "warn", "uk": "ok"}


def local_time(published, today=None):
    """'2026-12-07 11:40' (UTC) -> '07 Dec 11:40' in local time ('Today 11:40' for today)."""
    try:
        when = datetime.strptime(published, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).astimezone()
    except (TypeError, ValueError):
        return published or ""
    today = today or datetime.now().date()
    if when.date() == today:
        return "Today %s" % when.strftime("%H:%M")
    return when.strftime("%d %b %H:%M")


def important(item, reasons):
    """Counted in the tab's badge when unread: NCSC stories, and anything about this PC."""
    return N.BY_KEY.get(item["source"], {}).get("group") == N.UK or bool(reasons)


def build_rows(items, reasons_for, view, search="", unread_only=False, today=None):
    rows, needle = [], search.strip().lower()
    for item in items:
        source = N.BY_KEY.get(item["source"], {"name": item["source"], "group": ""})
        reasons = reasons_for(item)
        if view in N.GROUPS and source["group"] != view:
            continue
        if view == MINE and not reasons:
            continue
        if view == STARRED and not item["starred"]:
            continue
        if unread_only and item["read"]:
            continue
        text = " ".join((item["title"], item["summary"], source["name"], " ".join(item["cves"]))).lower()
        if needle and needle not in text:
            continue
        levels = [level for level, _t in reasons]
        status = "bad" if "bad" in levels else "warn" if levels else "uk" if source["group"] == N.UK else ""
        marker = ("★ " if item["starred"] else "") + ("●" if not item["read"] else "")
        rows.append({"key": item["id"], "cells": [marker, local_time(item["published"], today), source["name"],
                                                  item["title"]],
                     "status": status, "sort": [0 if item["read"] else 1, item["published"], source["name"].lower(),
                                                item["title"].lower()], "search": text})
    return rows


def detail_html(item, reasons, intel=True):
    source = N.BY_KEY.get(item["source"], {"name": item["source"], "group": ""})
    colour = {"bad": PALETTE["bad"], "warn": PALETTE["warn"], "info": PALETTE["text"]}
    link_style = "color:%s; text-decoration:none;" % PALETTE["accent"]
    parts = ["<p style='margin:0; font-size:12pt;'><b>%s</b></p>" % html.escape(item["title"]),
             "<p style='margin:4px 0 8px 0; color:%s;'>%s &nbsp;&middot;&nbsp; %s%s</p>" % (
                 PALETTE["muted"], html.escape(source["name"]), html.escape(local_time(item["published"])),
                 " &nbsp;&middot;&nbsp; starred" if item["starred"] else "")]
    for level, text in reasons:
        parts.append("<p style='margin:4px 0; color:%s;'>%s %s</p>" % (
            colour.get(level, PALETTE["text"]), "&#9888;" if level == "bad" else "&#9679;", html.escape(text)))
    if item["summary"]:
        parts.append("<p style='margin:10px 0;'>%s</p>" % html.escape(item["summary"]))
    if item["cves"]:
        cves = []
        for cve in item["cves"]:
            cves.append("%s%s" % (html.escape(cve), " (<a style='%s' href='intel:%s'>check</a>)" % (
                link_style, urllib.parse.quote(cve)) if intel else ""))
        parts.append("<p style='margin:8px 0;'>CVEs mentioned: %s</p>" % ", ".join(cves))
    parts.append("<p style='margin:14px 0 0 0;'><a style='%s; font-weight:600;' href='%s'>Read the full story on "
                 "%s &#8599;</a></p>" % (link_style, html.escape(item["link"]), html.escape(
                     urllib.parse.urlsplit(item["link"]).hostname or source["name"])))
    return "<div style='color:%s;'>%s</div>" % (PALETTE["text"], "".join(parts))


def short_problem(text, limit=90):
    """A feed error short enough for one line: the full text goes in the tooltip."""
    text = " ".join(html.unescape(str(text or "")).split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def feed_note(monitor, source):
    """'read 07 Dec 11:59, 20 stories', 'problem: ...' or 'not read yet' for one feed."""
    status = monitor.store.status(source["key"])
    if not source["url"]:
        return ("made from the KEV list, %d days with additions" % status["count"]) if status["updated"] else \
            "made from the KEV list once it has downloaded", ""
    if status["error"] and status["tried"] >= status["updated"]:
        return "problem: %s" % short_problem(status["error"]), status["error"]
    if status["updated"]:
        return "read %s, %d stories" % (datetime.fromtimestamp(status["updated"]).strftime("%d %b %H:%M"),
                                        status["count"]), ""
    return "not read yet", ""


class FeedsDialog(QDialog):
    """Choose which feeds are read, whether important new stories pop up, and which words mark a story as about
    your software."""

    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        from PySide6.QtWidgets import QScrollArea
        self.monitor = monitor
        self.setWindowTitle("News feeds")
        self.setWindowFlag(Qt.WindowType.WindowContextHelpButtonHint, False)
        self.setStyleSheet("QDialog { background: %(bg)s; } QScrollArea { border: none; background: transparent; }"
                           % PALETTE)
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(4, 4, 12, 4)
        layout.setSpacing(4)
        self.enabled = QCheckBox("Read news feeds")
        self.enabled.setChecked(monitor.enabled)
        self.popups = QCheckBox("Pop-ups for important new stories")
        self.popups.setChecked(monitor.popups)
        popup_note = QLabel("New NCSC news, and stories from the NCSC, CISA or vendors about an exploited flaw on "
                            "this PC or your software. News sites only pop up for a flaw on this PC.")
        popup_note.setObjectName("pageSub")
        popup_note.setWordWrap(True)
        popup_note.setContentsMargins(26, 0, 0, 4)
        for widget in (self.enabled, self.popups, popup_note):
            layout.addWidget(widget)
        self.boxes = {}
        for group in N.GROUPS:
            layout.addSpacing(8)
            layout.addWidget(self._title(group))
            for source in [s for s in N.SOURCES if s["group"] == group]:
                box = QCheckBox(source["name"])
                box.setChecked(monitor.source_on(source["key"]))
                box.setToolTip(source["url"] or "Made on this PC from CISA's Known Exploited Vulnerabilities list")
                note, full = feed_note(monitor, source)
                label = QLabel(note)
                label.setObjectName("pageSub")
                label.setWordWrap(True)
                label.setContentsMargins(26, 0, 0, 4)
                if full:
                    label.setToolTip(full)
                    label.setStyleSheet("color: %s;" % PALETTE["warn"])
                self.boxes[source["key"]] = box
                layout.addWidget(box)
                layout.addWidget(label)

        layout.addSpacing(10)
        layout.addWidget(self._title("Words that mark a story as about your software"))
        hint = QLabel("Taken from your installed programs. Untick any that pick out the wrong stories.")
        hint.setObjectName("pageSub")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.words = {}
        keywords = monitor.all_keywords()
        if not keywords:
            empty = QLabel("None yet: the installed programs are read shortly after Tracewire starts.")
            empty.setObjectName("pageSub")
            layout.addWidget(empty)
        for word, program in sorted(keywords.items()):
            box = QCheckBox("%s   (%s)" % (word, program))
            box.setChecked(word not in monitor.ignored)
            self.words[word] = box
            layout.addWidget(box)
        about = QLabel("Only each feed's headlines and short summaries are kept, on this PC. The full story opens on "
                       "the publisher's site when you click it.")
        about.setObjectName("pageSub")
        about.setWordWrap(True)
        layout.addSpacing(8)
        layout.addWidget(about)
        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidget(body)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 12, 16, 12)
        outer.addWidget(scroll, 1)
        outer.addWidget(buttons)
        self.resize(760, 620)       # a fixed, sensible size: long problems wrap instead of widening the window

    @staticmethod
    def _title(text):
        title = QLabel(text)
        title.setObjectName("cardTitle")
        return title

    def apply(self):
        for key, box in self.boxes.items():
            if box.isChecked() != self.monitor.source_on(key):
                self.monitor.set_source(key, box.isChecked())
        for word, box in self.words.items():
            if box.isChecked() == (word in self.monitor.ignored):
                self.monitor.set_keyword(word, box.isChecked())
        if self.popups.isChecked() != self.monitor.popups:
            self.monitor.set_popups(self.popups.isChecked())
        if self.enabled.isChecked() != self.monitor.enabled:
            self.monitor.set_enabled(self.enabled.isChecked())


class NewsTab(QWidget):
    def __init__(self, monitor, look_up=None, on_count=None, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.look_up = look_up
        self.on_count = on_count       # tells the Threat Center how many important stories are unread
        self.selected = None
        self.items = {}
        self._reasons = {}
        self._reasons_key = None
        self._shown = None

        self.view_box = QComboBox()
        self.view_box.addItems(list(VIEWS))
        from .threat_center_page import combo_style
        self.view_box.setStyleSheet(combo_style())
        self.view_box.currentTextChanged.connect(lambda _t: self.refresh(new_view=True))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search headlines, summaries and CVE numbers")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self.refresh())
        self.unread_only = QCheckBox("Unread only")
        self.unread_only.toggled.connect(lambda _on: self.refresh())
        update = self._button("Update now")
        update.clicked.connect(lambda: self.status.setText(self.monitor.update_now()))
        mark = self._button("Mark all read")
        mark.clicked.connect(self._mark_all_read)
        feeds = self._button("Feeds...")
        feeds.clicked.connect(self._feeds)
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        toolbar.addWidget(self.view_box)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(self.unread_only)
        for button in (update, mark, feeds):
            toolbar.addWidget(button)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.status.setWordWrap(True)

        self.model = RowTableModel(COLUMNS, tint_column=3, tint_field="status", tints=TINTS, parent=self)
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
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.horizontalHeader().setStretchLastSection(True)
        for column, width in enumerate((40, 160, 200)):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._selected_changed())

        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self._link)
        self.detail.setStyleSheet("QTextBrowser { background: %(panel_alt)s; color: %(text)s; border: 1px solid "
                                  "%(line)s; border-radius: 6px; padding: 6px; }" % PALETTE)
        self.star = self._button("Star")
        self.star.setToolTip("Starred stories are kept however old they get")
        self.star.clicked.connect(self._toggle_star)
        unread = self._button("Mark unread")
        unread.clicked.connect(self._mark_unread)
        actions = QHBoxLayout()
        actions.addWidget(self.star)
        actions.addWidget(unread)
        actions.addStretch(1)
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(12, 0, 0, 0)
        right_layout.addWidget(self.detail, 1)
        right_layout.addLayout(actions)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.table)
        splitter.addWidget(right)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([760, 460])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(8)
        layout.addLayout(toolbar)
        layout.addWidget(self.status)
        layout.addWidget(splitter, 1)
        monitor.changed.connect(self._changed)
        self.refresh()

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _changed(self):
        if self.isVisible():
            self.refresh()
        else:
            self._count_only()

    def reasons_for(self, item):
        """Relevance, cached until the installed software or the exploited-flaw lists change."""
        keywords = self.monitor.keywords()
        cves = self.monitor.cve_sets()
        key = (tuple(sorted(keywords)), len(cves[0]), tuple(sorted(cves[1])))
        if key != self._reasons_key:
            self._reasons_key, self._reasons = key, {}
            self._cache_inputs = (keywords, cves)
        if item["id"] not in self._reasons:
            self._reasons[item["id"]] = self.monitor.reasons(item, *self._cache_inputs)
        return self._reasons[item["id"]]

    def _count_only(self):
        if self.on_count is None:
            return
        items = self.monitor.store.items(self.monitor.active_sources())
        self.on_count(sum(1 for item in items if not item["read"] and important(item, self.reasons_for(item))))

    def refresh(self, new_view=False):
        items = self.monitor.store.items(self.monitor.active_sources())
        self.items = {item["id"]: item for item in items}
        rows = build_rows(items, self.reasons_for, self.view_box.currentText(), self.search.text(),
                          self.unread_only.isChecked())
        self.model.update(rows)
        if new_view:
            self.table.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        self._status_line(len(rows), len(items))
        if self.on_count is not None:
            self.on_count(sum(1 for item in items if not item["read"] and important(item, self.reasons_for(item))))
        if self.selected not in self.items:
            self.selected = None
        self._show_detail()

    def _status_line(self, shown, total):
        texts = ["%d of %d stories" % (shown, total)]
        if self.monitor.updating:
            texts.append("Reading %s..." % ", ".join(N.BY_KEY[k]["name"] for k in sorted(self.monitor.updating)))
        problems = []
        for key in self.monitor.feed_sources():
            status = self.monitor.store.status(key)
            if status["error"] and status["tried"] >= status["updated"]:
                problems.append(N.BY_KEY[key]["name"])
        if problems:
            texts.append("Could not read: %s (Feeds... shows why)" % ", ".join(problems))
        if not self.monitor.enabled:
            texts.append("News feeds are switched off (Feeds...)")
        elif not total:
            texts.append("The feeds are read shortly after Tracewire starts.")
        self.status.setText(" · ".join(texts))

    def _selected_changed(self):
        index = self.table.currentIndex()
        if not index.isValid():
            return
        self.selected = self.model.row_at(self.proxy.mapToSource(index).row())["key"]
        item = self.items.get(self.selected)
        if item and not item["read"]:
            self.monitor.store.set_read([item["id"]])
            item["read"] = True
            self._update_row(item)
            if self.on_count is not None:
                self.on_count(sum(1 for i in self.items.values() if not i["read"] and important(i, self.reasons_for(i))))
        self._show_detail()

    def _update_row(self, item):
        """Redraw one row (read or starred changed) without rebuilding the list."""
        rows = [dict(row) for row in self.model._rows]
        for row in rows:
            if row["key"] == item["id"]:
                row["cells"] = list(row["cells"])
                row["cells"][0] = ("★ " if item["starred"] else "") + ("●" if not item["read"] else "")
                row["sort"] = [0 if item["read"] else 1] + list(row["sort"][1:])
        self.model.update(rows)

    def _show_detail(self):
        item = self.items.get(self.selected) if self.selected else None
        self.star.setEnabled(item is not None)
        if item is None:
            self.detail.setHtml("<p style='color:%s;'>Select a story. Stories from the NCSC are shown in green; "
                                "ones about your software or an exploited flaw are amber or red.</p>"
                                % PALETTE["muted"])
            return
        self.star.setText("Unstar" if item["starred"] else "Star")
        scroll = self.detail.verticalScrollBar().value() if self._shown == item["id"] else 0
        self._shown = item["id"]
        self.detail.setHtml(detail_html(item, self.reasons_for(item), intel=self.look_up is not None))
        self.detail.verticalScrollBar().setValue(scroll)

    def _toggle_star(self):
        item = self.items.get(self.selected) if self.selected else None
        if item:
            item["starred"] = not item["starred"]
            self.monitor.store.set_starred(item["id"], item["starred"])
            self._update_row(item)
            self._show_detail()

    def _mark_unread(self):
        item = self.items.get(self.selected) if self.selected else None
        if item:
            self.monitor.store.set_read([item["id"]], False)
            item["read"] = False
            self._update_row(item)

    def _mark_all_read(self):
        ids = [row["key"] for row in self.model._rows]
        self.monitor.store.set_read(ids)
        self.refresh()
        self.status.setText("Marked %d stories as read." % len(ids))

    def _feeds(self):
        dialog = FeedsDialog(self.monitor, self.window())
        if dialog.exec() == QDialog.DialogCode.Accepted:
            dialog.apply()
            self.refresh()

    def _link(self, url):
        if url.scheme() == "intel":
            if self.look_up is not None:
                self.look_up(urllib.parse.unquote(url.path() or url.toString()[6:]))
            return
        from PySide6.QtGui import QDesktopServices
        QDesktopServices.openUrl(url)   # the full story, only when clicked
