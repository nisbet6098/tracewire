"""The Latency page's graph: one line per target, in milliseconds, over the last 10 minutes (live) or a longer range
from saved minutes (each point then shows the typical time for its group of minutes).

A ping that got no reply is shown as a short red mark along the bottom, and the line breaks there.
A rare very slow reply is drawn at the top edge (with a small cap) so one spike does not flatten everything else.

Line colours are a fixed set of clearly different hues (not the theme's own colours, which can be several shades of
one colour, as on Matrix), in a brighter set for dark themes and a deeper set for the light theme. Red is kept for
"no reply" marks only.
"""

import time

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget

from .latency import INTERVAL_SECONDS, WINDOW_SECONDS
from .theme import PALETTE

# Line colours, in the order targets are listed (nearest first): blue, orange, purple, green, pink, yellow, teal, grey
DARK_COLOURS = ("#4dc3ff", "#ffa94d", "#c38bff", "#69f07a", "#ff7eb6", "#ffe066", "#3ee6c8", "#b0b8c4")
LIGHT_COLOURS = ("#1c7ed6", "#e8590c", "#7048e8", "#2b8a3e", "#c2255c", "#a67c00", "#0c8599", "#495057")
MIN_CEILING = 20.0   # ms: the graph never zooms in further than this
STEPS = (5, 10, 20, 25, 50, 100, 200, 250, 500, 1000)


def _is_light(hex_colour):
    colour = QColor(hex_colour)
    return (0.299 * colour.red() + 0.587 * colour.green() + 0.114 * colour.blue()) > 140


def colour_for(position):
    colours = LIGHT_COLOURS if _is_light(PALETTE["bg"]) else DARK_COLOURS
    return colours[position % len(colours)]


def ago_text(seconds):
    """'10 min ago', '12 h ago', '3.5 days ago' for the time scale."""
    if seconds <= 0:
        return "now"
    if seconds < 3600:
        return "%d min ago" % round(seconds / 60)
    if seconds < 2 * 86400:
        return "%g h ago" % round(seconds / 3600, 1)
    return "%g days ago" % round(seconds / 86400, 1)


def ceiling_for(values):
    """A round top for the scale: above almost every reply, but not stretched by a single spike."""
    if not values:
        return MIN_CEILING
    ordered = sorted(values)
    high = ordered[min(len(ordered) - 1, int(len(ordered) * 0.98))]
    target = max(MIN_CEILING, high * 1.25)
    for step in STEPS:
        if step * 4 >= target:
            return step * 4
    return float(int(target / 1000 + 1) * 1000)


class LatencyChart(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.series = []   # [(colour, [(time, ms or None)], [times with lost pings])]
        self.now = time.time()
        self.window = WINDOW_SECONDS
        self.gap = INTERVAL_SECONDS * 2.5  # points further apart than this are not joined
        self.setMinimumHeight(220)

    def set_series(self, series, now=None, window=WINDOW_SECONDS, gap=None):
        """series: [(colour, points)] or [(colour, points, loss times)]. window: seconds shown, ending now.
        gap: seconds between points beyond which the line breaks (Tracewire was closed or paused)."""
        self.series = [item if len(item) == 3 else (item[0], item[1], []) for item in series]
        self.now = now or time.time()
        self.window = window
        self.gap = gap or INTERVAL_SECONDS * 2.5
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(self.font())
        font.setPointSizeF(max(7.5, font.pointSizeF() - 1.5))
        painter.setFont(font)

        plot = QRectF(56, 10, self.width() - 70, self.height() - 38)
        if plot.width() < 40 or plot.height() < 40:
            return
        values = [value for _colour, points, _lost in self.series for _moment, value in points if value is not None]
        ceiling = ceiling_for(values)
        start = self.now - self.window

        def x_of(moment):
            return plot.left() + (moment - start) / self.window * plot.width()

        def y_of(value):
            return plot.bottom() - min(value, ceiling) / ceiling * plot.height()

        # Grid and scale
        grid = QPen(QColor(PALETTE["line"]))
        grid.setWidthF(1.0)
        muted = QColor(PALETTE["muted"])
        for step in range(5):
            value = ceiling * step / 4
            y = y_of(value)
            painter.setPen(grid)
            painter.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            painter.setPen(muted)
            painter.drawText(QRectF(0, y - 9, plot.left() - 8, 18),
                             Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, "%g ms" % value)
        for part, align, shift in ((1.0, Qt.AlignmentFlag.AlignLeft, 0), (0.5, Qt.AlignmentFlag.AlignHCenter, 60),
                                   (0.0, Qt.AlignmentFlag.AlignRight, 120)):
            x = x_of(self.now - part * self.window)
            box = QRectF(x - shift, plot.bottom() + 6, 120, 18)
            painter.drawText(box, align | Qt.AlignmentFlag.AlignTop, ago_text(part * self.window))

        # Lines, nearest target last so it sits on top
        gap = self.gap
        lost = QColor(PALETTE["bad"])
        for colour, points, lost_times in reversed(self.series):
            painter.setPen(QPen(lost, 2))
            for moment in lost_times:  # saved minutes in which some pings got no reply
                if moment >= start:
                    x = x_of(moment)
                    painter.drawLine(QPointF(x, plot.bottom() - 6), QPointF(x, plot.bottom()))
            pen = QPen(QColor(colour))
            pen.setWidthF(1.8)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            path = QPainterPath()
            previous = None
            for moment, value in points:
                if moment < start:
                    continue
                if value is None:
                    painter.setPen(QPen(lost, 2))
                    x = x_of(moment)
                    painter.drawLine(QPointF(x, plot.bottom() - 6), QPointF(x, plot.bottom()))
                    previous = None
                    continue
                point = QPointF(x_of(moment), y_of(value))
                if previous is None or moment - previous > gap:
                    path.moveTo(point)
                else:
                    path.lineTo(point)
                previous = moment
                if value > ceiling:  # off the top: a small cap shows it was clipped
                    painter.setPen(QPen(QColor(colour), 2))
                    painter.drawLine(QPointF(point.x() - 3, plot.top()), QPointF(point.x() + 3, plot.top()))
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)
