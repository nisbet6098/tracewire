"""The Threat Center's Vulnerabilities tab: the flaws attackers are exploiting now (CISA KEV), how likely each is to be
exploited (EPSS), which ones affect the software on this computer, and the newest critical CVEs (NVD)."""

import html
from datetime import date, datetime

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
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

from . import vulns as V
from .table_model import RowTableModel
from .theme import PALETTE

NEEDS, ON_PC, ALL, RECENT_KEV, RANSOMWARE, NEW_CRITICAL, SOFTWARE = (
    "Needs attention on this PC", "All exploited flaws in my software", "All known exploited (CISA KEV)",
    "Listed in the last 30 days", "Used by ransomware", "New critical CVEs (NVD, last 7 days)", "My installed software")
VIEWS = (NEEDS, ON_PC, ALL, RECENT_KEV, RANSOMWARE, NEW_CRITICAL, SOFTWARE)
STATE_WORD = {V.UPDATE: "update", V.FIXED: "fixed", V.LIKELY: "likely fixed"}
KEV_COLUMNS = ["CVE", "Product", "Flaw", "Listed", "EPSS", "On this PC"]
NVD_COLUMNS = ["CVE", "Score", "Product", "Published", "Exploited", "EPSS"]
SOFTWARE_COLUMNS = ["Program", "Version", "Publisher", "Exploited flaws", "Newest listed"]
WIDTHS = {"kev": (165, 190, 290, 100, 70), "nvd": (165, 70, 220, 140, 80), "software": (300, 130, 200, 150)}
TINTS = {"bad": "bad", "warn": "warn", "ok": "ok", "faint": "faint"}
DWELL_MS = 1200          # NVD details are fetched once a CVE has stayed selected this long


def days_ago(text, today=None):
    try:
        then = datetime.strptime(text[:10], "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return None
    return ((today or date.today()) - then).days


def _age(text, today=None):
    """Days since a date, or a large number if it cannot be read (0 means today, so never use 'or' on this)."""
    age = days_ago(text, today)
    return 99999 if age is None else age


def summary_html(monitor, today=None):
    """The line at the top: what affects this PC, the last Windows update, and how fresh the lists are."""
    muted, text = PALETTE["muted"], PALETTE["text"]
    parts = []
    applies = monitor.applies
    needs = sum(1 for a in applies.values() if a.get("state") == V.UPDATE)
    older = [a for a in applies.values() if a["software"] and a.get("state") != V.UPDATE]
    programs = {s["name"] for a in older for s in a["software"]}
    windows_after = sum(1 for a in applies.values() if a["windows"] and a["after_update"])
    if not monitor.store.kev:
        parts.append("<span style='color:%s;'>No vulnerability list yet. %s</span>" % (
            muted, "It downloads shortly after Tracewire starts." if monitor.enabled
            else "Tick \"Download vulnerability lists\" to get it."))
    elif not monitor.scanned:
        parts.append("<span style='color:%s;'>Reading the installed programs...</span>" % muted)
    else:
        colour = PALETTE["bad"] if needs else PALETTE["ok"]
        parts.append("<span style='color:%s; font-weight:600;'>%s</span>" % (colour, (
            "%d exploited flaw%s need%s attention" % (needs, "" if needs == 1 else "s", "s" if needs == 1 else ""))
            if needs else "Nothing needs attention"))
        if older:
            parts.append("<span style='color:%s;'>%d older flaw%s in %d program%s fixed or likely fixed by updates"
                         "</span>" % (muted, len(older), "" if len(older) == 1 else "s", len(programs),
                                      "" if len(programs) == 1 else "s"))
    last = monitor.last_update
    if last:
        age = days_ago(last["date"], today)
        colour = PALETTE["bad"] if windows_after else (PALETTE["warn"] if age is not None and age > 45 else text)
        parts.append("<span style='color:%s;'>%s last updated %s (%s)%s</span>" % (
            colour, html.escape(monitor.windows["name"]), html.escape(_nice(last["date"])),
            "today" if age == 0 else "%d day%s ago" % (age, "" if age == 1 else "s") if age is not None else "?",
            ": %d exploited Windows flaw%s listed since" % (windows_after, "" if windows_after == 1 else "s")
            if windows_after else ""))
    elif monitor.scanned:
        parts.append("<span style='color:%s;'>Last Windows update: not known</span>" % muted)
    kev_info = monitor.store.status("kev")["info"]
    if monitor.store.kev:
        parts.append("<span style='color:%s;'>CISA KEV: %d flaws (catalog %s)</span>" % (
            muted, len(monitor.store.kev), html.escape(kev_info.get("version", "") or "?")))
    return " &nbsp;&middot;&nbsp; ".join(parts)


def _nice(day):
    try:
        return datetime.strptime(day[:10], "%Y-%m-%d").strftime("%d %b %Y")
    except (TypeError, ValueError):
        return day or "-"


def _epss_cell(score):
    return ("%.1f%%" % (score * 100), score) if score is not None else ("-", -1.0)


def kev_rows(monitor, view, search="", today=None):
    entries = monitor.store.kev
    if view == NEEDS:
        entries = [e for e in entries if monitor.applies.get(e["cve"], {}).get("state") == V.UPDATE]
    elif view == ON_PC:
        entries = [e for e in entries if e["cve"] in monitor.applies]
    elif view == RECENT_KEV:
        entries = [e for e in entries if 0 <= (_age(e["added"], today)) <= 30]
    elif view == RANSOMWARE:
        entries = [e for e in entries if e["ransomware"]]
    scores = monitor.store.epss(e["cve"] for e in entries)
    rows, needle = [], search.strip().lower()
    for entry in entries:
        applied = monitor.applies.get(entry["cve"])
        if applied is None:
            here, status = "", ""
        else:
            state = applied.get("state", V.LIKELY)
            if applied["windows"]:
                here = "Windows: %s" % STATE_WORD[state]
            else:
                here = "; ".join("%s: %s" % (name, STATE_WORD[st]) for name, st, _t in applied.get("notes", [])) or \
                    ", ".join(s["name"] for s in applied["software"])
            status = {V.UPDATE: "bad" if entry["ransomware"] or applied["windows"] else "warn", V.FIXED: "ok",
                      V.LIKELY: "faint"}[state]
        score, _pct = scores.get(entry["cve"], (None, None))
        epss_text, epss_sort = _epss_cell(score)
        product = "%s %s" % (entry["vendor"], entry["product"])
        cells = [entry["cve"], product, entry["name"] or entry["description"][:80], entry["added"], epss_text, here]
        search_text = " ".join(cells + [entry["description"]]).lower()
        if needle and needle not in search_text:
            continue
        rows.append({"key": entry["cve"], "cells": cells, "status": status,
                     "sort": [entry["cve"], product.lower(), cells[2].lower(), entry["added"], epss_sort, here.lower()],
                     "search": search_text})
    return rows


def nvd_rows(monitor, search=""):
    entries = monitor.store.recent()
    scores = monitor.store.epss(e["cve"] for e in entries)
    kev = {e["cve"] for e in monitor.store.kev}
    rows, needle = [], search.strip().lower()
    for entry in entries:
        score, _pct = scores.get(entry["cve"], (None, None))
        epss_text, epss_sort = _epss_cell(score)
        exploited = entry["cve"] in kev or entry.get("kev")
        product = ", ".join(entry["products"][:2]) or "-"
        cells = [entry["cve"], "%.1f" % entry["score"] if entry["score"] is not None else "-", product,
                 entry["published"], "Yes" if exploited else "", epss_text]
        search_text = " ".join(cells + [entry["description"]]).lower()
        if needle and needle not in search_text:
            continue
        rows.append({"key": entry["cve"], "cells": cells, "status": "bad" if exploited else "",
                     "sort": [entry["cve"], entry["score"] or 0.0, product.lower(), entry["published"],
                              1 if exploited else 0, epss_sort], "search": search_text})
    return rows


def software_rows(monitor, search=""):
    counts = {}
    by_cve = {e["cve"]: e for e in monitor.store.kev}
    for cve, applied in monitor.applies.items():
        states = {name: state for name, state, _t in applied.get("notes", [])}
        for software in applied["software"]:
            entry = counts.setdefault(software["name"], [0, 0, ""])
            entry[0] += 1
            entry[1] += states.get(software["name"]) == V.UPDATE
            entry[2] = max(entry[2], by_cve.get(cve, {}).get("added", ""))
    rows, needle = [], search.strip().lower()
    for software in monitor.software:
        count, update, newest = counts.get(software["name"], (0, 0, ""))
        flaws = ("%d to update, %d in all" % (update, count) if update else "%d, all older" % count) if count else ""
        cells = [software["name"], software["version"] or "-", software["publisher"] or "-", flaws, newest]
        search_text = " ".join(cells).lower()
        if needle and needle not in search_text:
            continue
        rows.append({"key": software["name"] + "|" + software["version"], "cells": cells,
                     "status": "bad" if update else "faint" if count else "",
                     "sort": [software["name"].lower(), software["version"], software["publisher"].lower(),
                              update * 10000 + count, newest], "search": search_text})
    return rows


def kev_detail_html(monitor, cve, today=None):
    entry = monitor.store.kev_entry(cve)
    nvd = monitor.store.nvd(cve)
    if entry is None and nvd is None:
        return ""
    colour = {"bad": PALETTE["bad"], "warn": PALETTE["warn"], "ok": PALETTE["ok"], "muted": PALETTE["muted"]}
    parts = ["<p style='margin:0; font-size:12pt;'><b>%s</b></p>" % html.escape(cve)]
    if entry:
        parts.append("<p style='margin:2px 0 8px 0;'>%s</p>" % html.escape(entry["name"] or "%s %s" % (
            entry["vendor"], entry["product"])))
        parts.append("<p style='margin:2px 0; color:%s;'>&#9888; Actively exploited: CISA listed it on %s.%s</p>" % (
            colour["bad"], html.escape(_nice(entry["added"])),
            " <b>Used in ransomware attacks.</b>" if entry["ransomware"] else ""))
    elif nvd and nvd.get("kev"):
        parts.append("<p style='margin:2px 0; color:%s;'>&#9888; On CISA's list of exploited flaws.</p>" % colour["bad"])
    applied = monitor.applies.get(cve)
    state_style = {V.UPDATE: (colour["bad"], "&#9888;"), V.FIXED: (colour["ok"], "&#10003;"),
                   V.LIKELY: (colour["muted"], "&#8226;")}
    if applied and applied["windows"]:
        style, mark = state_style[applied.get("state", V.LIKELY)]
        parts.append("<p style='margin:6px 0; color:%s;'>%s <b>Windows</b>: %s</p>" % (
            style, mark, html.escape(applied.get("reason", ""))))
    elif applied:
        for name, state, text in applied.get("notes", []):
            style, mark = state_style[state]
            parts.append("<p style='margin:6px 0; color:%s;'>%s <b>%s</b>: %s</p>" % (
                style, mark, html.escape(name), html.escape(text)))
    scores = monitor.store.epss([cve])
    if cve in scores:
        parts.append("<p style='margin:6px 0;'>EPSS: %s.</p>" % html.escape(V.epss_text(*scores[cve])))
    if nvd and nvd.get("score") is not None:
        parts.append("<p style='margin:6px 0;'>CVSS %s: <b>%.1f %s</b> <span style='color:%s;'>%s</span></p>" % (
            html.escape(nvd["cvss_version"]), nvd["score"], html.escape(nvd["severity"]), colour["muted"],
            html.escape(nvd["vector"])))
    description = (entry or {}).get("description") or (nvd or {}).get("description") or ""
    if description:
        parts.append("<p style='margin:8px 0;'>%s</p>" % html.escape(description))
    if nvd and nvd.get("description") and entry and nvd["description"] != entry["description"]:
        parts.append("<p style='margin:8px 0; color:%s;'>NVD: %s</p>" % (colour["muted"], html.escape(nvd["description"])))
    if entry:
        parts.append("<p style='margin:8px 0;'><b>What to do:</b> %s%s</p>" % (
            html.escape(entry["action"]),
            " <span style='color:%s;'>(US government deadline %s)</span>" % (colour["muted"], html.escape(_nice(entry["due"])))
            if entry["due"] else ""))
    facts = []
    if entry:
        facts.append("Vendor and product: %s %s" % (entry["vendor"], entry["product"]))
    if nvd and nvd.get("products"):
        facts.append("Affected (NVD): %s" % ", ".join(nvd["products"][:6]))
    weaknesses = (entry or {}).get("cwes") or (nvd or {}).get("cwes") or []
    if weaknesses:
        facts.append("Weakness: %s" % ", ".join(weaknesses))
    if nvd and nvd.get("published"):
        facts.append("Published: %s" % nvd["published"])
    if facts:
        parts.append("<p style='margin:8px 0; color:%s;'>%s</p>" % (colour["muted"], "<br>".join(html.escape(f) for f in facts)))
    parts.append("<p style='margin:12px 0 4px 0; color:%s;'>Read more (opens in your browser):</p><p style='margin:0; "
                 "line-height:160%%;'>%s</p>" % (colour["muted"], " &nbsp;&middot;&nbsp; ".join(
                     "<a style='color:%s; text-decoration:none;' href='%s'>%s</a>" % (
                         PALETTE["accent"], html.escape(url), html.escape(site)) for site, url in V.links(cve, entry))))
    return "<div style='color:%s;'>%s</div>" % (PALETTE["text"], "".join(parts))


def software_detail_html(monitor, name):
    software = next((s for s in monitor.software if s["name"] == name), None)
    if software is None:
        return ""
    flaws = [e for e in monitor.store.kev if any(s["name"] == name for s in monitor.applies.get(e["cve"], {})
                                                   .get("software", []))]
    parts = ["<p style='margin:0; font-size:12pt;'><b>%s</b></p>" % html.escape(name),
             "<p style='margin:4px 0; color:%s;'>Version %s &nbsp;&middot;&nbsp; %s%s</p>" % (
                 PALETTE["muted"], html.escape(software["version"] or "?"), html.escape(software["publisher"] or "?"),
                 " &nbsp;&middot;&nbsp; installed %s" % html.escape(_nice(software["installed"]))
                 if software["installed"] else "")]
    if flaws:
        parts.append("<p style='margin:8px 0; color:%s;'>&#9679; %d actively exploited flaw%s in this program "
                     "(CISA KEV). Keep it on the latest version.</p>" % (PALETTE["warn"], len(flaws),
                                                                          "" if len(flaws) == 1 else "s"))
        for entry in flaws[:25]:
            parts.append("<p style='margin:2px 0;'>%s &nbsp;<span style='color:%s;'>%s, listed %s%s</span></p>" % (
                html.escape(entry["cve"]), PALETTE["muted"], html.escape(entry["name"] or entry["product"]),
                html.escape(_nice(entry["added"])), ", ransomware" if entry["ransomware"] else ""))
    else:
        parts.append("<p style='margin:8px 0; color:%s;'>&#10003; No flaws in CISA's list of actively exploited "
                     "vulnerabilities match this program. That does not mean it has no flaws: keep it updated.</p>"
                     % PALETTE["ok"])
    return "<div style='color:%s;'>%s</div>" % (PALETTE["text"], "".join(parts))


class VulnerabilitiesTab(QWidget):
    def __init__(self, monitor, look_up=None, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self.look_up = look_up
        self.selected = None
        self.view = None
        self.nvd_problems = {}
        self._shown = None       # the row whose details are showing (a new row starts at the top)

        self.summary = QLabel("")
        self.summary.setWordWrap(True)
        self.summary.setTextFormat(Qt.TextFormat.RichText)
        self.view_box = QComboBox()
        self.view_box.addItems(list(VIEWS))
        from .threat_center_page import combo_style
        self.view_box.setStyleSheet(combo_style())
        self.view_box.currentTextChanged.connect(lambda _t: self.refresh(force_model=True))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search: CVE, vendor, product, words in the description")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _t: self.refresh())
        update = QPushButton("Update now")
        update.setObjectName("toggle")
        update.setCursor(Qt.CursorShape.PointingHandCursor)
        update.clicked.connect(self._update_now)
        self.enabled = QCheckBox("Download vulnerability lists")
        self.enabled.setToolTip("CISA KEV twice a day, EPSS daily, new critical CVEs from the NVD every 6 hours. "
                                "Only public lists are downloaded; nothing about this PC is sent.")
        self.enabled.setChecked(monitor.enabled)
        self.enabled.toggled.connect(monitor.set_enabled)
        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        toolbar.addWidget(self.view_box)
        toolbar.addWidget(self.search, 1)
        toolbar.addWidget(update)
        toolbar.addWidget(self.enabled)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.status.setWordWrap(True)

        self.models = {
            "kev": RowTableModel(KEV_COLUMNS, tint_column=5, tint_field="status", tints=TINTS, parent=self),
            "nvd": RowTableModel(NVD_COLUMNS, tint_column=4, tint_field="status", tints=TINTS, parent=self),
            "software": RowTableModel(SOFTWARE_COLUMNS, tint_column=3, tint_field="status", tints=TINTS, parent=self),
        }
        self.kind = "kev"
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self.proxy.setSourceModel(self.models["kev"])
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
        self.table.selectionModel().currentRowChanged.connect(lambda *_: self._selected_changed())

        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self._link)
        self.detail.setStyleSheet("QTextBrowser { background: %(panel_alt)s; color: %(text)s; border: 1px solid "
                                  "%(line)s; border-radius: 6px; padding: 6px; }" % PALETTE)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([720, 480])

        self.credits = QLabel("Sources: CISA Known Exploited Vulnerabilities (public domain) \u00b7 EPSS scores by "
                              "FIRST (first.org/epss) \u00b7 %s" % V.NVD_NOTICE)
        self.credits.setObjectName("pageSub")
        self.credits.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(self.summary)
        layout.addLayout(toolbar)
        layout.addWidget(self.status)
        layout.addWidget(splitter, 1)
        layout.addWidget(self.credits)

        self.dwell = QTimer(self)
        self.dwell.setSingleShot(True)
        self.dwell.timeout.connect(self._fetch_nvd)
        monitor.changed.connect(self._changed)
        monitor.nvd_ready.connect(self._nvd_ready)
        self._chose_default = False

    def showEvent(self, event):
        super().showEvent(event)
        if not self._chose_default and self.monitor.scanned and self.monitor.store.kev:
            self._chose_default = True
            self.view_box.setCurrentText(NEEDS)
        self.refresh(force_model=True)

    def _changed(self):
        if self.isVisible():
            self.refresh()

    def refresh(self, force_model=False):
        view = self.view_box.currentText()
        kind = "nvd" if view == NEW_CRITICAL else "software" if view == SOFTWARE else "kev"
        if kind != self.kind:
            self.kind = kind
            self.selected = None
            self.proxy.setSourceModel(self.models[kind])   # the view keeps its selection model: no reconnecting
        search = self.search.text()
        if kind == "kev":
            rows = kev_rows(self.monitor, view, search)
        elif kind == "nvd":
            rows = nvd_rows(self.monitor, search)
        else:
            rows = software_rows(self.monitor, search)
        self.models[kind].update(rows)
        if self.view != view:          # a new view starts sorted newest (or most affected) first
            self.view = view
            for column, width in enumerate(WIDTHS[kind]):
                self.table.setColumnWidth(column, width)
            self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
            self.selected = None
        self.summary.setText(summary_html(self.monitor))
        self._status_line(view, len(rows))
        if self.selected is None and rows:
            self.table.selectRow(0)
            self._selected_changed()   # row 0 may already have been current, which sends no signal
        else:
            self._show_detail()

    def _status_line(self, view, count):
        busy = [V.SOURCES[s]["name"] for s in self.monitor.updating]
        problems = []
        for source in V.SOURCES:
            status = self.monitor.store.status(source)
            if status["error"] and status["tried"] >= status["updated"]:
                problems.append("%s: %s" % (V.SOURCES[source]["name"], status["error"]))
        texts = ["%d shown" % count]
        if view == NEEDS and self.monitor.scanned and not count and self.monitor.store.kev:
            texts = ["Nothing needs attention: no exploited flaw is listed after your last Windows update, and none "
                     "affects your installed versions or was listed in the last %d days." % V.NEW_DAYS]
        elif view == NEEDS and count:
            texts = ["%d need attention. Tracewire checks each version with the NVD in the background (a few a "
                     "minute); proven-fixed ones drop off this list." % count]
        if busy:
            texts.append("Updating %s..." % ", ".join(busy))
        if self.monitor.scanning:
            texts.append("Reading installed programs...")
        kev = self.monitor.store.status("kev")
        epss = self.monitor.store.status("epss")
        if kev["updated"]:
            texts.append("KEV checked %s" % datetime.fromtimestamp(kev["updated"]).strftime("%d %b %H:%M"))
        if epss["info"].get("date"):
            texts.append("EPSS scores from %s" % _nice(epss["info"]["date"]))
        if problems:
            texts.append("Problem: " + " | ".join(problems))
        self.status.setText(" · ".join(texts))

    def _selected_changed(self):
        index = self.table.currentIndex()
        if not index.isValid():
            self.selected = None
        else:
            row = self.models[self.kind].row_at(self.proxy.mapToSource(index).row())
            self.selected = row["key"]
        self._show_detail()
        if self.kind != "software" and self.selected:
            self.dwell.start(DWELL_MS)

    def _show_detail(self):
        if not self.selected:
            self.detail.setHtml("<p style='color:%s;'>Select a row to see what the flaw is, whether it affects "
                                "this PC, and what to do.</p>" % PALETTE["muted"])
            return
        if self.kind == "software":
            page = software_detail_html(self.monitor, self.selected.rsplit("|", 1)[0])
        else:
            page = kev_detail_html(self.monitor, self.selected)
            if page and self.monitor.store.nvd(self.selected) is None:
                problem = self.nvd_problems.get(self.selected)
                if problem:
                    note = problem
                elif self.selected in self.monitor.nvd.wanted or self.monitor.nvd.busy:
                    note = "Getting the severity score from the NVD (it allows a few requests a minute)..."
                else:
                    note = "The NVD severity score loads when you stay on a row for a moment."
                page += "<p style='color:%s;'>%s</p>" % (PALETTE["muted"], html.escape(note))
        scroll = self.detail.verticalScrollBar().value() if self._shown == self.selected else 0
        self._shown = self.selected
        self.detail.setHtml(page)
        self.detail.verticalScrollBar().setValue(scroll)

    def _fetch_nvd(self):
        if self.kind != "software" and self.selected and self.selected.startswith("CVE-"):
            if self.monitor.request_nvd(self.selected):
                self._show_detail()

    def _nvd_ready(self, cve, problem):
        if problem:
            self.nvd_problems[cve] = problem
        if cve == self.selected:
            self._show_detail()

    def _update_now(self):
        self.status.setText(self.monitor.update_now() or self.status.text())

    def _link(self, url):
        from PySide6.QtGui import QDesktopServices
        QDesktopServices.openUrl(url)   # only when clicked
