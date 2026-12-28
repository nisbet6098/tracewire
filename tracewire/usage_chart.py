"""A bar chart of data used over time: one stacked bar per hour or day, with a hover tooltip."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QToolTip, QWidget

from .formatting import format_bytes
from .theme import PALETTE
from .usage import label_step, nice_ceiling

LEFT_MARGIN = 70   # room for the size labels on the left
BOTTOM_MARGIN = 26  # room for the time labels underneath
MIN_BYTES = 1_000_000  # the chart never zooms in tighter than this, so a trickle never fills it


class UsageChart(QWidget):
    """Slots are dicts with "label", "down", "up" and "tooltip" (see usage.build_report)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.slots = []
        self._hover = None
        self.setMinimumHeight(170)
        self.setMouseTracking(True)

    def set_slots(self, slots):
        self.slots = list(slots)
        self.update()

    def _plot(self):
        return QRectF(LEFT_MARGIN, 8, self.width() - LEFT_MARGIN - 8, self.height() - 8 - BOTTOM_MARGIN)

    def _index_at(self, x):
        plot = self._plot()
        if not self.slots or plot.width() <= 0 or not (plot.left() <= x <= plot.right()):
            return None
        return min(len(self.slots) - 1, int((x - plot.left()) / (plot.width() / len(self.slots))))

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(self.font())
        font.setPointSize(9)
        painter.setFont(font)
        metrics = QFontMetrics(font)

        plot = self._plot()
        if plot.width() < 40 or plot.height() < 40:
            return
        peak = max((slot["down"] + slot["up"] for slot in self.slots), default=0)
        ceiling = nice_ceiling(max(peak * 1.1, MIN_BYTES))

        # Grid lines and the size labels
        grid = QPen(QColor(PALETTE["line"]))
        grid.setWidthF(1.0)
        for step in range(5):
            y = plot.bottom() - plot.height() * step / 4
            painter.setPen(grid)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            text = "0" if step == 0 else format_bytes(ceiling * step / 4)
            painter.setPen(QColor(PALETTE["faint"]))
            painter.drawText(QPointF(plot.left() - 8 - metrics.horizontalAdvance(text),
                                     y + (metrics.ascent() - metrics.descent()) / 2), text)

        if not self.slots:
            return
        count = len(self.slots)
        column = plot.width() / count
        bar = max(2.0, min(column * 0.62, 30.0))
        every = label_step(count, int(plot.width()))
        painter.setPen(Qt.PenStyle.NoPen)

        for index, slot in enumerate(self.slots):
            x = plot.left() + column * index + (column - bar) / 2
            if index == self._hover:
                painter.setBrush(QColor(PALETTE["panel_alt"]))
                painter.drawRect(QRectF(plot.left() + column * index, plot.top(), column, plot.height()))
            down_height = plot.height() * slot["down"] / ceiling
            up_height = plot.height() * slot["up"] / ceiling
            if down_height > 0:
                painter.setBrush(QColor(PALETTE["inbound"]))
                painter.drawRect(QRectF(x, plot.bottom() - down_height, bar, down_height))
            if up_height > 0:
                painter.setBrush(QColor(PALETTE["outbound"]))
                painter.drawRect(QRectF(x, plot.bottom() - down_height - up_height, bar, up_height))

            if index % every == 0:
                label = slot["label"]
                painter.setPen(QColor(PALETTE["muted"]))
                painter.drawText(QPointF(x + bar / 2 - metrics.horizontalAdvance(label) / 2,
                                         plot.bottom() + 6 + metrics.ascent()), label)
                painter.setPen(Qt.PenStyle.NoPen)

    def mouseMoveEvent(self, event):
        index = self._index_at(event.position().x())
        if index != self._hover:
            self._hover = index
            self.update()
        if index is None:
            QToolTip.hideText()
        else:
            QToolTip.showText(event.globalPosition().toPoint(), self.slots[index]["tooltip"], self)

    def leaveEvent(self, event):
        self._hover = None
        QToolTip.hideText()
        self.update()