"""Custom-painted widgets used by the pages."""

import math
from collections import deque

from PySide6.QtCore import QPointF, QRectF
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetrics,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
)
from PySide6.QtWidgets import QWidget

from .formatting import format_rate
from .theme import PALETTE

HISTORY_SECONDS = 120          # how much time the chart shows
MIN_CEILING_BITS = 80_000      # the chart never zooms in tighter than 80 Kbps


def _nice_ceiling(value):
    """Round up to 1, 2, 4, 8 or 10 times a power of ten so the grid labels read cleanly."""
    if value <= 0:
        return 1.0
    magnitude = 10 ** math.floor(math.log10(value))
    for step in (1, 2, 4, 8, 10):
        if value <= step * magnitude:
            return float(step * magnitude)
    return float(10 * magnitude)


class TrafficChart(QWidget):
    """Live area chart of download (inbound) and upload (outbound) speed."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.down = deque([0.0] * HISTORY_SECONDS, maxlen=HISTORY_SECONDS)
        self.up = deque([0.0] * HISTORY_SECONDS, maxlen=HISTORY_SECONDS)
        self.setMinimumHeight(240)

    def add_sample(self, down, up):
        """Add one second of data (bytes per second) and redraw."""
        self.down.append(down)
        self.up.append(up)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        font = QFont(self.font())
        font.setPointSize(9)
        painter.setFont(font)
        metrics = QFontMetrics(font)

        left, right, top, bottom = 76, 14, 10, 26
        plot = QRectF(left, top, self.width() - left - right, self.height() - top - bottom)
        if plot.width() < 50 or plot.height() < 50:
            return

        # Scale the chart to the busiest moment, with a little headroom.
        peak_bits = max(max(self.down), max(self.up)) * 8
        ceiling_bits = _nice_ceiling(max(peak_bits * 1.1, MIN_CEILING_BITS))
        ceiling = ceiling_bits / 8  # same unit as the stored samples (bytes per second)

        grid_pen = QPen(QColor(PALETTE["line"]))
        grid_pen.setWidthF(1.0)
        label_color = QColor(PALETTE["faint"])

        for step in range(5):
            fraction = step / 4
            y = plot.bottom() - plot.height() * fraction
            painter.setPen(grid_pen)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))

            number, unit = format_rate(ceiling * fraction)
            text = "%s %s" % (number, unit)
            painter.setPen(label_color)
            painter.drawText(
                QPointF(left - 10 - metrics.horizontalAdvance(text), y + metrics.ascent() / 2 - 1),
                text,
            )

        self._draw_series(painter, self.down, plot, ceiling, PALETTE["inbound"])
        self._draw_series(painter, self.up, plot, ceiling, PALETTE["outbound"])

        painter.setPen(label_color)
        baseline = self.height() - 6
        painter.drawText(QPointF(plot.left(), baseline), "%d min ago" % (HISTORY_SECONDS // 60))
        painter.drawText(QPointF(plot.right() - metrics.horizontalAdvance("now"), baseline), "now")

    @staticmethod
    def _draw_series(painter, values, plot, ceiling, color_hex):
        count = len(values)
        step = plot.width() / (count - 1)
        points = [
            QPointF(
                plot.left() + index * step,
                plot.bottom() - plot.height() * min(value / ceiling, 1.0),
            )
            for index, value in enumerate(values)
        ]

        line = QPainterPath()
        line.moveTo(points[0])
        for point in points[1:]:
            line.lineTo(point)

        area = QPainterPath(line)
        area.lineTo(QPointF(plot.right(), plot.bottom()))
        area.lineTo(QPointF(plot.left(), plot.bottom()))
        area.closeSubpath()

        color = QColor(color_hex)
        fade_top = QColor(color)
        fade_top.setAlpha(110)
        fade_bottom = QColor(color)
        fade_bottom.setAlpha(4)
        gradient = QLinearGradient(0, plot.top(), 0, plot.bottom())
        gradient.setColorAt(0, fade_top)
        gradient.setColorAt(1, fade_bottom)
        painter.fillPath(area, QBrush(gradient))

        pen = QPen(color)
        pen.setWidthF(2.0)
        painter.strokePath(line, pen)