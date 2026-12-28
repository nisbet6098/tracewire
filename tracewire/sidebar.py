"""The sidebar: pages grouped under a few headings (Monitor, Network, Performance, Security), with Settings on its
own at the bottom.

Clicking a heading opens it and closes the others, so the list stays short as pages are added. The section holding
the page you are on opens by itself, including when a pop-up or a button takes you there. A closed heading shows the
total of its pages' badges, for example "Security (12)". The pages themselves (and their order in the main window's
stack) are unchanged: the sidebar only works out which page index to show.
"""

import re

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import QAbstractItemView, QFrame, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget

from .theme import PALETTE

GROUPS = [
    ("Monitor", ["Overview", "Traffic", "Connections", "Usage", "History"]),
    ("Network", ["Network Map", "Hosts", "Locations", "Interfaces", "Protocols"]),
    ("Performance", ["Latency", "Speed Test", "Troubleshoot"]),
    ("Security", ["Alerts", "Threat Center"]),
    ("Tools", ["Network tools", "Web checks", "Wi-Fi tools"]),
]
PINNED = ["Settings"]     # on its own at the bottom of the sidebar
PAGE_ROLE = Qt.ItemDataRole.UserRole          # child: the page's index in the stack; heading: -1
OPEN, CLOSED = "▾", "▸"             # the arrow in front of a heading


def group_layout(titles):
    """[(heading, [titles])] for the pages that exist; any page not in GROUPS or PINNED goes under "More" so none is
    lost. Headings with no pages are left out."""
    placed, layout = set(PINNED), []
    for heading, members in GROUPS:
        present = [title for title in members if title in titles]
        placed.update(present)
        if present:
            layout.append((heading, present))
    rest = [title for title in titles if title not in placed]
    if rest:
        layout.append(("More", rest))
    return layout


def badge_total(labels):
    """The sum of the numbers in brackets in some labels: "Alerts  (6)", "Network Map  (2 new)" -> 8."""
    total = 0
    for label in labels:
        found = re.search(r"\((\d+)", label)
        if found:
            total += int(found.group(1))
    return total


def _tree(parent=None):
    tree = QTreeWidget(parent)
    tree.setObjectName("nav")
    tree.setHeaderHidden(True)
    tree.setRootIsDecorated(False)          # our own arrows, in the heading text
    tree.setIndentation(14)
    tree.setExpandsOnDoubleClick(False)
    tree.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
    tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    tree.setStyleSheet(
        "QTreeWidget#nav { background: transparent; border: none; outline: none; }"
        "QTreeWidget#nav::item { padding: 8px 10px; margin: 1px 0px; border-radius: 8px; color: %(muted)s; }"
        "QTreeWidget#nav::item:hover { background: %(panel)s; color: %(text)s; }"
        "QTreeWidget#nav::item:selected { background: %(panel_alt)s; color: %(text)s; }"
        "QTreeWidget#nav::branch { background: transparent; border: none; image: none; }" % PALETTE)
    return tree


class Sidebar(QWidget):
    """Grouped navigation, with pinned pages (Settings) at the bottom. page_changed sends the stack index of the
    page chosen."""

    page_changed = Signal(int)

    def __init__(self, titles, parent=None):
        super().__init__(parent)
        self.titles = list(titles)
        self.labels = {title: title for title in self.titles}   # what each page's line says (with any badge)
        self.headings = {}       # heading -> its QTreeWidgetItem
        self.items = {}          # page title -> its QTreeWidgetItem
        self.group_of = {}       # page title -> heading (pinned pages: None)
        self.tree = _tree()
        self.bottom = _tree()
        heading_font = QFont(self.font())
        heading_font.setBold(True)
        for heading, members in group_layout(self.titles):
            top = QTreeWidgetItem([heading])
            top.setData(0, PAGE_ROLE, -1)
            top.setFlags(Qt.ItemFlag.ItemIsEnabled)       # a heading opens and closes, it is never "the page"
            top.setFont(0, heading_font)
            top.setForeground(0, QColor(PALETTE["text"]))
            self.tree.addTopLevelItem(top)
            self.headings[heading] = top
            for title in members:
                child = QTreeWidgetItem([title])
                child.setData(0, PAGE_ROLE, self.titles.index(title))
                top.addChild(child)
                self.items[title] = child
                self.group_of[title] = heading
        pinned = [title for title in PINNED if title in self.titles]
        for title in pinned:
            item = QTreeWidgetItem([title])
            item.setData(0, PAGE_ROLE, self.titles.index(title))
            item.setFont(0, heading_font)
            self.bottom.addTopLevelItem(item)
            self.items[title] = item
            self.group_of[title] = None
        self.bottom.setFixedHeight(46 * max(1, len(pinned)))
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setStyleSheet("color: %s;" % PALETTE["line"])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(self.tree, 1)
        layout.addWidget(line)
        layout.addWidget(self.bottom)
        if not pinned:
            line.hide()
            self.bottom.hide()
        for tree in (self.tree, self.bottom):
            tree.itemClicked.connect(self._clicked)
            tree.currentItemChanged.connect(self._current_changed)
        self._refresh_headings()

    # ---- choosing pages ----

    def select_index(self, index):
        """Show the page at this stack index (opens its section)."""
        if 0 <= index < len(self.titles):
            self.select(self.titles[index])

    def select(self, title):
        item = self.items.get(title)
        if item is None:
            return
        heading = self.group_of[title]
        if heading is None:
            self.bottom.setCurrentItem(item)
        else:
            self._open_only(heading)
            self.tree.setCurrentItem(item)

    def current_index(self):
        for tree in (self.tree, self.bottom):
            item = tree.currentItem()
            if item is not None and item.data(0, PAGE_ROLE) != -1 and item.isSelected():
                return item.data(0, PAGE_ROLE)
        return -1

    def _clicked(self, item, _column=0):
        if item.data(0, PAGE_ROLE) == -1:          # a heading: open it (closing the others), or close it again
            heading = next(name for name, top in self.headings.items() if top is item)
            if item.isExpanded():
                item.setExpanded(False)
            else:
                self._open_only(heading)
            self._refresh_headings()
        else:
            self._choose(item)

    def _current_changed(self, current, _previous):
        if current is not None and current.data(0, PAGE_ROLE) != -1:
            self._choose(current)

    def _choose(self, item):
        """One page at a time: choosing in the groups clears Settings at the bottom, and the other way round."""
        index = item.data(0, PAGE_ROLE)
        other = self.bottom if self.group_of.get(self.titles[index]) is not None else self.tree
        other.clearSelection()
        if self._shown != index:
            self._shown = index
            self.page_changed.emit(index)

    _shown = None

    def _open_only(self, heading):
        for name, top in self.headings.items():
            top.setExpanded(name == heading)
        self._refresh_headings()

    # ---- badges ----

    def set_label(self, title, text):
        """A page's line, for example "Alerts  (6)". A closed heading shows the total of its pages' badges."""
        if title not in self.items:
            return
        self.labels[title] = text
        self.items[title].setText(0, text)
        self._refresh_headings()

    def _refresh_headings(self):
        for heading, top in self.headings.items():
            members = [title for title, group in self.group_of.items() if group == heading]
            total = badge_total(self.labels[title] for title in members)
            show_total = total and not top.isExpanded()
            top.setText(0, "%s %s%s" % (OPEN if top.isExpanded() else CLOSED, heading,
                                        "  (%d)" % total if show_total else ""))
            top.setForeground(0, QColor(PALETTE["warn"] if show_total else PALETTE["text"]))
