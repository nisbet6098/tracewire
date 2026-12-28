"""The Network Map page: your router, the devices around it and the routers between you and the internet."""

from datetime import datetime
from html import escape

from PySide6.QtCore import QSortFilterProxyModel, Qt, QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .netmap import DEVICE_COLUMN_WIDTHS, DEVICE_COLUMNS, KIND_LABELS, ago, device_rows, device_type_text, display_name
from .netmap_view import NetworkMapView
from .table_model import RowTableModel
from .theme import PALETTE

CLOCK_MS = 30000   # how often the "5 min ago" times in the table are refreshed while the page is open

_SCAN_BUTTON_STYLE = (
    "QPushButton { background: %(accent)s; color: %(bg)s; border: none; border-radius: 8px;"
    " padding: 9px 22px; font-weight: 600; }"
    "QPushButton:hover { background: %(text)s; }"
    "QPushButton:disabled { background: %(line)s; color: %(faint)s; }"
) % PALETTE

_NOTHING_SELECTED = "Click a device on the map to see its details."


class DeviceFilter(QSortFilterProxyModel):
    """Sorts the device table and hides rows that do not match the search box."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.words = []
        self.setSortRole(Qt.ItemDataRole.UserRole)

    def set_text(self, text):
        self.words = text.lower().split()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row, source_parent):
        row = self.sourceModel().row_at(source_row)
        return all(word in row["search"] for word in self.words)


class NetMapPage(QWidget):
    def __init__(self, monitor, parent=None):
        super().__init__(parent)
        self.monitor = monitor
        self._shown_version = -1
        self._named_key = ""

        heading = QLabel("Network Map")
        heading.setObjectName("pageTitle")
        sub = QLabel("Your router, the devices on your network, and the way out to the internet")
        sub.setObjectName("pageSub")
        note = QLabel(
            "Tracewire asks your network who is there, using the same tools as the Windows command line "
            "(ping, arp and tracert). Nothing is installed on other devices and no traffic is captured by a scan."
        )
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        # Toolbar
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.scan_button = QPushButton("Scan now")
        self.scan_button.setStyleSheet(_SCAN_BUTTON_STYLE)
        self.scan_button.setCursor(Qt.CursorShape.PointingHandCursor)
        toolbar = QHBoxLayout()
        toolbar.addWidget(self.status, 1)
        toolbar.addWidget(self.scan_button)

        # Number cards
        self.values = {}
        cards = QHBoxLayout()
        cards.setSpacing(16)
        for key, caption in (("found", "Devices found"), ("online", "Online now"), ("new", "New devices"),
                             ("routers", "Routers to the internet"), ("network", "Network")):
            card = QFrame()
            card.setObjectName("card")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(20, 14, 20, 14)
            card_layout.setSpacing(2)
            label = QLabel(caption)
            label.setObjectName("statCaption")
            value = QLabel("-")
            value.setObjectName("statValue")
            if key == "new":
                self.new_value = value
            card_layout.addWidget(label)
            card_layout.addWidget(value)
            cards.addWidget(card, 1)
            self.values[key] = value

        self.warning = QLabel("")
        self.warning.setObjectName("warning")
        self.warning.setWordWrap(True)
        self.warning.hide()

        # The banner shown when devices you have not marked as known are on your network
        self.banner = QFrame()
        self.banner.setObjectName("card")
        banner_layout = QHBoxLayout(self.banner)
        banner_layout.setContentsMargins(20, 12, 20, 12)
        banner_layout.setSpacing(16)
        self.banner_text = QLabel("")
        self.banner_text.setObjectName("warning")
        self.banner_text.setWordWrap(True)
        self.approve_all_button = QPushButton("Mark all as known")
        self.approve_all_button.setObjectName("toggle")
        self.approve_all_button.setCursor(Qt.CursorShape.PointingHandCursor)
        banner_layout.addWidget(self.banner_text, 1)
        banner_layout.addWidget(self.approve_all_button)
        self.banner.hide()

        # The map. It grows as tall as it needs to, and the whole page scrolls when the window is small.
        self.view = NetworkMapView()

        # The details of the device you click
        self.details = QFrame()
        self.details.setObjectName("card")
        self.details.setFixedWidth(290)
        details_layout = QVBoxLayout(self.details)
        details_layout.setContentsMargins(20, 16, 20, 16)
        details_layout.setSpacing(6)
        self.details_title = QLabel("Details")
        self.details_title.setObjectName("cardTitle")
        self.details_text = QLabel(_NOTHING_SELECTED)
        self.details_text.setObjectName("pageSub")
        self.details_text.setWordWrap(True)
        self.details_text.setTextFormat(Qt.TextFormat.RichText)
        self.details_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.details_text.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        details_layout.addWidget(self.details_title)
        details_layout.addWidget(self.details_text, 1)

        self.approve_button = QPushButton("Mark as known")
        self.approve_button.setObjectName("toggle")
        self.approve_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.approve_button.setToolTip("You recognise this device. Tracewire will stop flagging it as new.")
        self.approve_button.hide()
        details_layout.addWidget(self.approve_button)

        # Give the selected device or router a name of your own
        self.name_label = QLabel("Your name for it")
        self.name_label.setObjectName("pageSub")
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("For example: BT Home Hub")
        self.name_edit.setMaxLength(40)
        self.name_button = QPushButton("Save name")
        self.name_button.setObjectName("toggle")
        self.name_button.setCursor(Qt.CursorShape.PointingHandCursor)
        name_row = QHBoxLayout()
        name_row.setSpacing(8)
        name_row.addWidget(self.name_edit, 1)
        name_row.addWidget(self.name_button)
        details_layout.addSpacing(6)
        details_layout.addWidget(self.name_label)
        details_layout.addLayout(name_row)
        self.name_label.hide()
        self.name_edit.hide()
        self.name_button.hide()

        body = QHBoxLayout()
        body.setSpacing(16)
        body.addWidget(self.view, 1)
        body.addWidget(self.details, 0, Qt.AlignmentFlag.AlignTop)

        # The table of every device
        table_title = QLabel("All devices")
        table_title.setObjectName("cardTitle")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search devices")
        self.search.setClearButtonEnabled(True)
        self.model = RowTableModel(DEVICE_COLUMNS, tint_column=8, tint_field="trust",
                                   tints={"New": "warn", "Known": "muted", "This computer": "accent"}, parent=self)
        self.proxy = DeviceFilter(self)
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
        self.table.setMinimumHeight(260)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setHighlightSections(False)
        for column, width in enumerate(DEVICE_COLUMN_WIDTHS):
            self.table.setColumnWidth(column, width)
        self.table.sortByColumn(8, Qt.SortOrder.AscendingOrder)  # new devices first
        self.table_summary = QLabel("")
        self.table_summary.setObjectName("pageSub")

        self.path_note = QLabel("")
        self.path_note.setObjectName("pageSub")
        self.path_note.setWordWrap(True)
        self.path_note.hide()
        limits = QLabel(
            "Good to know: a scan finds devices that are switched on and answering. Devices with a made-up "
            "(private) address are usually phones, tablets and laptops. Tracewire cannot yet see which switch "
            "or access point each device uses, so devices are grouped by type instead."
        )
        limits.setObjectName("pageSub")
        limits.setWordWrap(True)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addWidget(note)
        layout.addSpacing(10)
        layout.addLayout(toolbar)
        layout.addSpacing(6)
        layout.addLayout(cards)
        layout.addSpacing(8)
        layout.addWidget(self.warning)
        layout.addWidget(self.banner)
        layout.addSpacing(4)
        layout.addLayout(body)
        layout.addSpacing(14)
        layout.addWidget(table_title)
        layout.addSpacing(4)
        layout.addWidget(self.search)
        layout.addSpacing(8)
        layout.addWidget(self.table)
        layout.addSpacing(4)
        layout.addWidget(self.table_summary)
        layout.addSpacing(10)
        layout.addWidget(self.path_note)
        layout.addSpacing(4)
        layout.addWidget(limits)
        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.clock = QTimer(self)
        self.clock.setInterval(CLOCK_MS)
        self.clock.timeout.connect(self._update_table)
        self._syncing = False

        self.scan_button.clicked.connect(lambda: self.monitor.scan())
        self.view.selected.connect(self._map_selected)
        self.search.textChanged.connect(self.proxy.set_text)
        self.table.selectionModel().currentRowChanged.connect(self._table_selected)
        self.approve_button.clicked.connect(self._approve_selected)
        self.approve_all_button.clicked.connect(self.monitor.approve_all)
        self.name_button.clicked.connect(self._save_name)
        self.name_edit.returnPressed.connect(self._save_name)
        self.monitor.changed.connect(self.refresh)
        self.refresh()

    # ---- scanning (the monitor also scans in the background, see Settings) ----

    def showEvent(self, event):
        super().showEvent(event)
        if self.monitor.last_scan is None and not self.monitor.scanning:
            self.monitor.scan()
        self.clock.start()
        self._update_table()
        self.refresh()

    def hideEvent(self, event):
        super().hideEvent(event)
        self.clock.stop()

    # ---- showing the results ----

    def refresh(self):
        monitor = self.monitor
        self.status.setText(monitor.status)
        self.scan_button.setEnabled(not monitor.scanning)
        self.scan_button.setText("Scanning..." if monitor.scanning else "Scan now")

        if monitor.error:
            self.warning.setText(monitor.error)
            self.warning.show()
        else:
            self.warning.hide()

        # Redraw the map only when a scan has finished or a name has changed
        if monitor.version != self._shown_version:
            self._shown_version = monitor.version
            self.view.set_data(list(monitor.devices.values()), monitor.gateway_ip, monitor.upstream)
            self._update_cards()
            self._update_path_note()
            self._update_banner()
            self._update_table()
            self._show_details(self.view.selected_key)

    def _update_cards(self):
        monitor = self.monitor
        online = sum(1 for device in monitor.devices.values() if device["online"])
        self.values["found"].setText(str(len(monitor.devices)))
        self.values["online"].setText(str(online))
        yours = [hop for hop in monitor.upstream if not hop.get("isp")]
        self.values["routers"].setText(str(1 + len(yours)) if monitor.gateway_ip else "-")
        fresh = len(monitor.new_devices())
        self.values["new"].setText(str(fresh))
        self.new_value.setStyleSheet("color: %s;" % (PALETTE["warn"] if fresh else PALETTE["text"]))
        self.values["network"].setText(monitor.network or "-")

    def _update_path_note(self):
        monitor = self.monitor
        yours = [hop for hop in monitor.upstream if not hop.get("isp")]
        if not yours:
            self.path_note.hide()
            return
        routers = [monitor.gateway_ip] + [hop["ip"] for hop in yours]
        self.path_note.setText(
            "Your traffic passes through %d routers before it reaches the internet (%s). A router behind "
            "another router is often called double NAT. It is common and usually fine, but it can get in the "
            "way of port forwarding and some online games." % (len(routers), ", then ".join(routers))
        )
        self.path_note.show()

    def _update_banner(self):
        fresh = self.monitor.new_devices()
        if not fresh:
            self.banner.hide()
            return
        names = ", ".join(display_name(device) for device in fresh[:4])
        more = "" if len(fresh) <= 4 else " and %d more" % (len(fresh) - 4)
        self.banner_text.setText(
            "%d new device%s on your network: %s%s. If you do not recognise %s, check your router's device list "
            "and consider changing your Wi-Fi password. Phones and laptops often use a made-up address, so a new "
            "name can still be a device you own."
            % (len(fresh), "" if len(fresh) == 1 else "s", names, more, "it" if len(fresh) == 1 else "them"))
        self.banner.show()

    def _update_table(self):
        monitor = self.monitor
        devices = list(monitor.devices.values())
        self.model.update(device_rows(devices, datetime.now()))
        online = sum(1 for device in devices if device["online"])
        text = "%d device%s, %d online, %d new." % (len(devices), "" if len(devices) == 1 else "s",
                                                     online, len(monitor.new_devices()))
        if monitor.book.error:
            text += " " + monitor.book.error
        self.table_summary.setText(text)

    def focus_device(self, key):
        """Highlight this device on the map and in the table, with its details (used when you click a pop-up).
        Returns False if the device is not on the current network's list."""
        if key not in self.monitor.devices:
            return False
        self.refresh()
        if self.search.text():
            self.search.clear()  # the search box could be hiding it
        self.view.set_selected(key)
        self._show_details(key)
        self._select_in_table(key)
        return True

    def _map_selected(self, key):
        self._show_details(key)
        self._select_in_table(key)

    def _select_in_table(self, key):
        """Highlight the row for `key` (or nothing), without sending the choice back to the map."""
        self._syncing = True
        try:
            for position in range(self.model.rowCount()):
                if self.model.row_at(position)["key"] == key:
                    index = self.proxy.mapFromSource(self.model.index(position, 0))
                    if index.isValid():
                        self.table.selectRow(index.row())
                        self.table.scrollTo(index)
                        return
            self.table.clearSelection()
        finally:
            self._syncing = False

    def _table_selected(self, *_):
        if self._syncing:
            return
        index = self.table.currentIndex()
        if not index.isValid():
            return
        key = self.model.row_at(self.proxy.mapToSource(index).row())["key"]
        self.view.set_selected(key)
        self._show_details(key)

    def _approve_selected(self):
        key = self.view.selected_key
        if key in self.monitor.devices:
            self.monitor.approve(key)

    def _show_name_box(self, key):
        """Shows the rename box for a device or router. `key` is "" for nothing."""
        self._named_key = key
        visible = bool(key) and key != "internet"
        self.name_label.setVisible(visible)
        self.name_edit.setVisible(visible)
        self.name_button.setVisible(visible)
        if visible:
            self.name_edit.setText(self.monitor.nicknames.get(key, ""))

    def _save_name(self):
        if self._named_key:
            self.monitor.set_nickname(self._named_key, self.name_edit.text())

    def _show_details(self, key):
        monitor = self.monitor
        self.approve_button.setVisible(False)
        if key != self._named_key or not key:
            self._show_name_box(key if (key == "internet" or key.startswith("hop:") or key in monitor.devices) else "")
        if not key:
            self.details_title.setText("Details")
            self.details_text.setText(_NOTHING_SELECTED)
            return

        device_now = monitor.devices.get(key)
        self.approve_button.setVisible(bool(device_now) and not device_now.get("approved", True))

        if key == "internet":
            self.details_title.setText("The internet")
            text = "Everything beyond your routers."
            if monitor.internet_ip:
                text += "<br><br>The first public address your traffic reaches is %s." % escape(monitor.internet_ip)
            self.details_text.setText(text)
            return

        if key.startswith("hop:"):
            address = key[4:]
            hop = next((h for h in monitor.upstream if h["ip"] == address), None)
            self.details_title.setText((hop or {}).get("nickname") or (hop or {}).get("name") or "Router")
            if (hop or {}).get("isp"):
                self.details_text.setText(
                    self._table([("Type", KIND_LABELS["isp"]), ("Address", address)])
                    + "<br>This address is in a private range but sits beyond your internet provider's router, "
                      "so it is most likely part of your provider's own network. That is a guess.")
            else:
                self.details_text.setText(self._table([("Type", KIND_LABELS["upstream"]), ("Address", address)])
                                          + "<br>This router sits between your own router and the internet.")
            return

        device = monitor.devices.get(key)
        if device is None:
            self.details_title.setText("Details")
            self.details_text.setText(_NOTHING_SELECTED)
            return

        now = datetime.now()
        kind = "Your router (gateway)" if device.get("is_gateway") else device_type_text(device)
        rows = [("Type", kind), ("Address", device["ip"]), ("MAC", device["mac"] or "unknown")]
        if device.get("vendor"):
            rows.append(("Maker", device["vendor"]))
        elif device.get("private_mac"):
            rows.append(("Maker", "hidden (private address)"))
        if device.get("name"):
            rows.append(("Name", device["name"]))
        rows.append(("Status", "Online" if device["online"] else "Not seen in the latest scan"))
        if not device.get("approved", True):
            rows.append(("Trust", "New: not marked as known yet"))
        rows.append(("First seen", ago(device["first_seen"], now)))
        rows.append(("Last seen", ago(device["last_seen"], now)))
        self.details_title.setText(display_name(device))
        text = self._table(rows)
        if device.get("private_mac") and not device.get("is_this"):
            text += ("<br>This device uses a made-up address for this network, a privacy feature on phones, "
                     "tablets and many laptops. It is a guess that it is one of those.")
        text += "<br>The type is a guess from the name and the maker."
        self.details_text.setText(text)

    @staticmethod
    def _table(rows):
        cells = "".join(
            "<tr><td style='color:%s; padding-right:12px; padding-bottom:3px'>%s</td>"
            "<td style='color:%s; padding-bottom:3px'>%s</td></tr>"
            % (PALETTE["muted"], escape(label), PALETTE["text"], escape(value))
            for label, value in rows
        )
        return "<table>%s</table>" % cells
