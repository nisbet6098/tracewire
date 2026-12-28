"""The network map itself: the internet at the top, then your routers, then your devices in groups.

Tracewire cannot see which switch or access point a device is plugged into, so devices are grouped by
type under the router instead of being joined to it one by one."""

import time

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import QToolTip, QWidget

from .netmap import display_name, ip_sort_key
from .theme import PALETTE

RADIUS = 26          # size of a device circle
TIER_GAP = 112       # vertical space between the internet, each router and the router's groups
CELL_WIDTH = 132     # horizontal space for one device inside a group
CELL_HEIGHT = 108    # vertical space for one row of devices
HEADER_HEIGHT = 36   # space for a group's title
TOP = 54
SPINE_X = 26         # the line that joins the router to every group

GROUPS = [
    ("network", "Network devices"),
    ("computer", "Computers"),
    ("phone", "Phones and tablets"),
    ("smart", "Smart and media devices"),
    ("device", "Other devices"),
]


def _color(name, alpha=255):
    color = QColor(PALETTE[name])
    color.setAlpha(alpha)
    return color


class NetworkMapView(QWidget):
    selected = Signal(str)  # the key of the clicked device, or "" when you click empty space

    def __init__(self, parent=None):
        super().__init__(parent)
        self.devices = []
        self.gateway_ip = ""
        self.upstream = []
        self.selected_key = ""
        self._hover = ""
        self._nodes = []      # what is drawn: dicts with x, y, kind, label, sub, key, online, ...
        self._panels = []     # (rect, title) for each group
        self._paths = []      # (QPainterPath, online) lines from the router to each group, and up the chain
        self._grid = QPolygonF()
        self._phase = 0.0

        self.setMouseTracking(True)
        self.setMinimumHeight(420)

        self._timer = QTimer(self)
        self._timer.setInterval(60)
        self._timer.timeout.connect(self._tick)

    # ---- data ----

    def set_data(self, devices, gateway_ip, upstream):
        self.devices = list(devices)
        self.gateway_ip = gateway_ip
        self.upstream = list(upstream)
        self._layout()
        self.update()

    def set_selected(self, key):
        self.selected_key = key
        self.update()

    # ---- layout ----

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._layout()

    def _layout(self):
        width = max(self.width(), 480)
        center = width / 2
        nodes, panels, paths = [], [], []

        def node(key, kind, label, sub, x, y, online=True, this=False, gateway=False, tip=""):
            item = {"key": key, "kind": kind, "label": label, "sub": sub, "x": x, "y": y,
                    "online": online, "this": this, "gateway": gateway, "tip": tip or label, "new": False}
            nodes.append(item)
            return item

        y = TOP
        chain = [node("internet", "internet", "Internet", "", center, y, tip="The internet")]
        for hop in reversed(self.upstream):
            y += TIER_GAP
            provider = hop.get("isp", False)
            label = hop.get("nickname") or hop.get("name") or ("Provider network" if provider else "Router")
            chain.append(node("hop:" + hop["ip"], "isp" if provider else "upstream", label, hop["ip"], center, y,
                              tip="%s\n%s\n%s" % (label, hop["ip"], "Probably your internet provider's network"
                                                    if provider else "Upstream router")))

        gateway = next((d for d in self.devices if d.get("is_gateway")), None)
        if gateway:
            y += TIER_GAP
            chain.append(node(gateway["key"], "router", display_name(gateway), gateway["ip"], center, y,
                              online=gateway["online"], gateway=True, tip=self._tip(gateway)))

        for upper, lower in zip(chain, chain[1:]):
            path = QPainterPath(QPointF(upper["x"], upper["y"] + RADIUS))
            path.lineTo(lower["x"], lower["y"] - RADIUS)
            paths.append((path, lower["online"]))

        # The devices, grouped by type
        hub = chain[-1]
        others = [d for d in self.devices if not d.get("is_gateway")]
        panel_x = SPINE_X + 24
        panel_width = max(CELL_WIDTH + 24, width - panel_x - 24)
        columns = max(1, int((panel_width - 24) // CELL_WIDTH))
        top = y + TIER_GAP * 0.62

        for kind, title in GROUPS:
            members = [d for d in others if d["kind"] == kind or (kind == "device" and d["kind"] not in
                       [name for name, _ in GROUPS])]
            if not members:
                continue
            members.sort(key=lambda d: (not d.get("is_this"), not d["online"], ip_sort_key(d["ip"])))
            rows = (len(members) + columns - 1) // columns
            height = HEADER_HEIGHT + rows * CELL_HEIGHT + 10
            used = min(columns, len(members))
            rect = QRectF(panel_x, top, max(used * CELL_WIDTH + 24, 200), height)
            online = sum(1 for d in members if d["online"])
            fresh = sum(1 for d in members if not d.get("approved", True))
            panels.append((rect, "%s  ·  %d" % (title, len(members)) +
                           ("" if online == len(members) else "  (%d online)" % online) +
                           ("" if not fresh else "  (%d new)" % fresh)))

            for index, device in enumerate(members):
                row, column = divmod(index, columns)
                nodes.append({
                    "key": device["key"], "kind": device["kind"], "label": display_name(device),
                    "sub": device["ip"], "online": device["online"], "this": bool(device.get("is_this")),
                    "gateway": False, "tip": self._tip(device), "new": not device.get("approved", True),
                    "x": rect.left() + 12 + CELL_WIDTH * (column + 0.5),
                    "y": rect.top() + HEADER_HEIGHT + row * CELL_HEIGHT + RADIUS + 4,
                })

            # The line from the router, down the left-hand spine, into this group
            stub_y = rect.top() + HEADER_HEIGHT / 2
            path = QPainterPath(QPointF(hub["x"], hub["y"] + RADIUS))
            elbow = hub["y"] + RADIUS + 26
            path.lineTo(hub["x"], elbow)
            path.lineTo(SPINE_X, elbow)
            path.lineTo(SPINE_X, stub_y)
            path.lineTo(rect.left(), stub_y)
            paths.append((path, online > 0))
            top += height + 16

        self._nodes, self._panels, self._paths = nodes, panels, paths

        bottom = max(top, y + 2 * RADIUS + 60) + 16
        self.setMinimumHeight(int(max(420, bottom)))

        # A faint dot grid for the background
        grid = QPolygonF()
        for gx in range(14, width, 26):
            for gy in range(14, int(max(bottom, self.height())), 26):
                grid.append(QPointF(gx, gy))
        self._grid = grid

    @staticmethod
    def _tip(device):
        lines = [display_name(device), device["ip"]]
        if device.get("mac"):
            lines.append(device["mac"])
        if not device.get("approved", True):
            lines.append("New device: not marked as known yet")
        if device.get("is_this"):
            lines.append("This computer")
        elif not device["online"]:
            lines.append("Not seen in the latest scan")
        return "\n".join(lines)

    # ---- animation ----

    def showEvent(self, event):
        super().showEvent(event)
        self._timer.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self._timer.stop()

    def _tick(self):
        self._phase = (time.monotonic() * 0.16) % 1.0
        if self._paths:
            self.update()

    # ---- mouse ----

    def _node_at(self, position):
        for item in self._nodes:
            area = QRectF(item["x"] - CELL_WIDTH / 2 + 8, item["y"] - RADIUS - 4, CELL_WIDTH - 16, 2 * RADIUS + 44)
            if area.contains(position):
                return item
        return None

    def mouseMoveEvent(self, event):
        item = self._node_at(event.position())
        key = item["key"] if item else ""
        if key != self._hover:
            self._hover = key
            self.setCursor(Qt.CursorShape.PointingHandCursor if item else Qt.CursorShape.ArrowCursor)
            self.update()
        if item:
            QToolTip.showText(event.globalPosition().toPoint(), item["tip"], self)
        else:
            QToolTip.hideText()

    def leaveEvent(self, event):
        self._hover = ""
        self.update()

    def mousePressEvent(self, event):
        if event.button() != Qt.MouseButton.LeftButton:
            return
        item = self._node_at(event.position())
        self.selected_key = item["key"] if item else ""
        self.selected.emit(self.selected_key)
        self.update()

    # ---- drawing ----

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(_color("panel"))
        painter.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), 12, 12)
        pen = QPen(_color("line", 150))
        pen.setWidthF(2.0)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        painter.drawPoints(self._grid)

        if not self._nodes:
            return

        # Group panels
        title_font = QFont(self.font())
        title_font.setPointSize(9)
        title_font.setBold(True)
        for rect, title in self._panels:
            painter.setPen(QPen(_color("line"), 1))
            painter.setBrush(_color("panel_alt", 200))
            painter.drawRoundedRect(rect, 10, 10)
            painter.setFont(title_font)
            painter.setPen(_color("muted"))
            painter.drawText(QRectF(rect.left() + 14, rect.top() + 4, rect.width() - 20, HEADER_HEIGHT - 8),
                             Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, title)

        # Lines, then the small dots that travel along them
        for path, online in self._paths:
            line = QPen(_color("line" if not online else "faint", 200 if online else 140), 1.6)
            painter.setPen(line)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)
        painter.setPen(Qt.PenStyle.NoPen)
        for index, (path, online) in enumerate(self._paths):
            if not online:
                continue
            for offset in (0.0, 0.5):
                spot = path.pointAtPercent((self._phase + offset + index * 0.11) % 1.0)
                painter.setBrush(_color("accent", 230))
                painter.drawEllipse(spot, 2.6, 2.6)

        for item in self._nodes:
            self._draw_node(painter, item)

    def _node_color(self, item):
        if item["this"]:
            return _color("accent")
        if item["kind"] in ("internet", "isp"):
            return _color("inbound")
        if item["kind"] in ("router", "upstream"):
            return _color("outbound")
        return _color("text")

    def _draw_node(self, painter, item):
        center = QPointF(item["x"], item["y"])
        color = self._node_color(item)
        painter.save()
        if not item["online"]:
            painter.setOpacity(0.38)

        chosen = item["key"] == self.selected_key
        if chosen or item["key"] == self._hover:
            glow = _color("accent", 70 if chosen else 40)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(glow)
            painter.drawEllipse(center, RADIUS + 7, RADIUS + 7)
        if item["this"] or item["gateway"]:
            halo = QPen(color, 1)
            painter.setPen(halo)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(center, RADIUS + 4, RADIUS + 4)

        painter.setPen(QPen(color, 2))
        painter.setBrush(_color("panel"))
        painter.drawEllipse(center, RADIUS, RADIUS)
        self._draw_icon(painter, item["kind"], center, color)

        if item["new"]:
            # A small warning dot on the corner of a device you have not marked as known yet
            spot = QPointF(item["x"] + RADIUS * 0.72, item["y"] - RADIUS * 0.72)
            painter.setPen(QPen(_color("panel"), 2))
            painter.setBrush(_color("warn"))
            painter.drawEllipse(spot, 8, 8)
            badge_font = QFont(self.font())
            badge_font.setPointSize(8)
            badge_font.setBold(True)
            painter.setFont(badge_font)
            painter.setPen(_color("bg"))
            painter.drawText(QRectF(spot.x() - 8, spot.y() - 8, 16, 16), Qt.AlignmentFlag.AlignCenter, "!")

        label_font = QFont(self.font())
        label_font.setPointSize(9)
        label_font.setBold(item["this"] or item["gateway"] or item["kind"] == "internet")
        sub_font = QFont(self.font())
        sub_font.setPointSize(8)

        painter.setFont(label_font)
        painter.setPen(_color("text"))
        text = QFontMetrics(label_font).elidedText(item["label"], Qt.TextElideMode.ElideRight, CELL_WIDTH - 20)
        painter.drawText(QRectF(item["x"] - CELL_WIDTH / 2, item["y"] + RADIUS + 5, CELL_WIDTH, 16),
                         Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, text)
        if item["sub"]:
            painter.setFont(sub_font)
            painter.setPen(_color("muted"))
            painter.drawText(QRectF(item["x"] - CELL_WIDTH / 2, item["y"] + RADIUS + 21, CELL_WIDTH, 15),
                             Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignVCenter, item["sub"])
        painter.restore()

    @staticmethod
    def _draw_icon(painter, kind, center, color):
        pen = QPen(color, 1.8)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        x, y = center.x(), center.y()

        if kind in ("internet", "isp"):
            painter.drawEllipse(center, 11, 11)
            painter.drawEllipse(center, 5, 11)
            painter.drawLine(QPointF(x - 11, y), QPointF(x + 11, y))
        elif kind in ("router", "upstream", "network"):
            painter.drawRoundedRect(QRectF(x - 12, y + 1, 24, 10), 3, 3)
            painter.drawLine(QPointF(x - 7, y + 1), QPointF(x - 10, y - 10))
            painter.drawLine(QPointF(x + 7, y + 1), QPointF(x + 10, y - 10))
            painter.setBrush(color)
            painter.drawEllipse(QPointF(x - 6, y + 6), 1.3, 1.3)
            painter.drawEllipse(QPointF(x - 2, y + 6), 1.3, 1.3)
        elif kind == "computer":
            painter.drawRoundedRect(QRectF(x - 11, y - 10, 22, 15), 2, 2)
            painter.drawLine(QPointF(x, y + 5), QPointF(x, y + 10))
            painter.drawLine(QPointF(x - 6, y + 10), QPointF(x + 6, y + 10))
        elif kind == "phone":
            painter.drawRoundedRect(QRectF(x - 6, y - 11, 12, 22), 3, 3)
            painter.drawLine(QPointF(x - 2, y + 7), QPointF(x + 2, y + 7))
        elif kind == "smart":
            painter.drawEllipse(center, 10, 10)
            painter.setBrush(color)
            painter.drawEllipse(center, 3, 3)
        else:
            painter.drawRoundedRect(QRectF(x - 8, y - 8, 16, 16), 4, 4)
            painter.setBrush(color)
            painter.drawEllipse(center, 1.8, 1.8)
