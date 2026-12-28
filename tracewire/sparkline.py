"""A small axis-free chart of recent download and upload speed."""

from PySide6.QtCore import QPointF, QRectF
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget

from .theme import PALETTE
from .widgets import TrafficChart

MIN_CEILING = 12_500  # bytes per second (100 Kbps), so a little idle noise never fills the chart


class Sparkline(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.down = [0.0, 0.0]
        self.up = [0.0, 0.0]
        self.setMinimumSize(180, 84)

    def set_data(self, down, up):
        """Give it the recent speeds in bytes per second, oldest first, and redraw."""
        self.down = list(down) if len(down) >= 2 else [0.0, 0.0]
        self.up = list(up) if len(up) >= 2 else [0.0, 0.0]
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        plot = QRectF(0, 6, self.width(), self.height() - 12)
        if plot.width() < 20 or plot.height() < 20:
            return

        ceiling = max(max(max(self.down), max(self.up)) * 1.15, MIN_CEILING)

        baseline = QPen(QColor(PALETTE["line"]))
        baseline.setWidthF(1.0)
        painter.setPen(baseline)
        painter.drawLine(QPointF(plot.left(), plot.bottom()), QPointF(plot.right(), plot.bottom()))

        TrafficChart._draw_series(painter, self.down, plot, ceiling, PALETTE["inbound"])
        TrafficChart._draw_series(painter, self.up, plot, ceiling, PALETTE["outbound"])