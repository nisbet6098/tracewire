"""Small custom-painted charts that show how a total is split up."""

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter, QPen
from PySide6.QtWidgets import QWidget

from .theme import PALETTE

# Slice colours in order. "Other" always gets the grey one.
SLICE_COLORS = [PALETTE["inbound"], PALETTE["outbound"], PALETTE["accent"], PALETTE["ok"], PALETTE["warn"]]


class DonutChart(QWidget):
    """A ring chart with a legend on the right. Items are (label, count) pairs, biggest first."""

    LEGEND_ROW = 24

    def __init__(self, parent=None):
        super().__init__(parent)
        self.items = []
        self.formatter = str          # how a count is written, e.g. as a data size
        self.caption = "connections"  # the small word under the total in the middle
        self.setMinimumHeight(190)

    def set_format(self, formatter, caption):
        self.formatter = formatter
        self.caption = caption
        self.update()

    def set_items(self, items):
        self.items = [(label, value) for label, value in items if value > 0]
        self.update()

    @staticmethod
    def _color(index, label):
        if label == "Other":
            return QColor(PALETTE["faint"])
        return QColor(SLICE_COLORS[index % len(SLICE_COLORS)])

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        width, height = self.width(), self.height()
        size = min(height - 8, width * 0.45)
        if size < 60:
            return
        thickness = size * 0.17
        ring = QRectF(4 + thickness / 2, (height - size) / 2 + thickness / 2, size - thickness, size - thickness)
        total = sum(value for _, value in self.items)

        # The grey track underneath, then one arc per item. Qt measures angles in 1/16 of a degree,
        # starting at 3 o'clock and going anticlockwise, so we start at 90 degrees and sweep negatively.
        track = QPen(QColor(PALETTE["line"]))
        track.setWidthF(thickness)
        track.setCapStyle(Qt.PenCapStyle.FlatCap)
        painter.setPen(track)
        painter.drawArc(ring, 0, 360 * 16)

        if total:
            gap = 1.5 if len(self.items) > 1 else 0.0
            start = 90.0
            for index, (label, value) in enumerate(self.items):
                sweep = 360.0 * value / total
                pen = QPen(self._color(index, label))
                pen.setWidthF(thickness)
                pen.setCapStyle(Qt.PenCapStyle.FlatCap)
                painter.setPen(pen)
                painter.drawArc(ring, int(round((start - gap / 2) * 16)), int(round(-max(sweep - gap, 0.5) * 16)))
                start -= sweep

        # The total in the middle
        centre_x, centre_y = 4 + size / 2, height / 2
        big = QFont(self.font())
        big.setPointSize(20)
        big.setBold(True)
        small = QFont(self.font())
        small.setPointSize(10)
        big_metrics, small_metrics = QFontMetrics(big), QFontMetrics(small)
        block = big_metrics.ascent() + 2 + small_metrics.height()
        number_baseline = centre_y - block / 2 + big_metrics.ascent()
        number = self.formatter(total)
        painter.setFont(big)
        painter.setPen(QColor(PALETTE["text"]))
        painter.drawText(QPointF(centre_x - big_metrics.horizontalAdvance(number) / 2, number_baseline), number)
        caption = self.caption
        painter.setFont(small)
        painter.setPen(QColor(PALETTE["muted"]))
        painter.drawText(
            QPointF(centre_x - small_metrics.horizontalAdvance(caption) / 2, number_baseline + 2 + small_metrics.ascent()),
            caption,
        )

        # The legend
        legend_left = 4 + size + 24
        legend_width = width - legend_left - 8
        if legend_width < 100 or not total:
            return
        font = QFont(self.font())
        font.setPointSize(10)
        painter.setFont(font)
        metrics = QFontMetrics(font)
        rows = max(1, int(height // self.LEGEND_ROW))
        top = max(0.0, (height - self.LEGEND_ROW * min(len(self.items), rows)) / 2)
        for index, (label, value) in enumerate(self.items[:rows]):
            y = top + self.LEGEND_ROW * index
            baseline = y + self.LEGEND_ROW / 2 + (metrics.ascent() - metrics.descent()) / 2

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(self._color(index, label))
            painter.drawRoundedRect(QRectF(legend_left, y + self.LEGEND_ROW / 2 - 5, 10, 10), 3, 3)

            right = "%s (%d%%)" % (self.formatter(value), round(100 * value / total))
            right_width = metrics.horizontalAdvance(right)
            label_width = max(10, int(legend_width - 18 - right_width - 12))
            painter.setPen(QColor(PALETTE["text"]))
            painter.drawText(
                QPointF(legend_left + 18, baseline), metrics.elidedText(label, Qt.TextElideMode.ElideRight, label_width)
            )
            painter.setPen(QColor(PALETTE["muted"]))
            painter.drawText(QPointF(legend_left + legend_width - right_width, baseline), right)


class BarList(QWidget):
    """Horizontal bars for a few labelled counts. Items are (label, count, colour) triples."""

    ROW = 30

    def __init__(self, parent=None):
        super().__init__(parent)
        self.items = []
        self.formatter = str  # how a count is written, e.g. as a data size
        self.setMinimumHeight(self.ROW)

    def set_format(self, formatter):
        self.formatter = formatter
        self.update()

    def set_items(self, items):
        self.items = list(items)
        self.setMinimumHeight(max(1, len(self.items)) * self.ROW)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = QFont(self.font())
        font.setPointSize(10)
        painter.setFont(font)
        metrics = QFontMetrics(font)

        label_width = 110
        value_width = max([48] + [metrics.horizontalAdvance(self.formatter(value)) + 8 for _, value, _ in self.items])
        track_left = label_width
        track_width = self.width() - label_width - value_width - 12
        if track_width < 20:
            return
        biggest = max((value for _, value, _ in self.items), default=0)

        for index, (label, value, color) in enumerate(self.items):
            middle = index * self.ROW + self.ROW / 2
            baseline = middle + (metrics.ascent() - metrics.descent()) / 2

            painter.setPen(QColor(PALETTE["muted"]))
            painter.drawText(QPointF(0, baseline), label)

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(PALETTE["line"]))
            painter.drawRoundedRect(QRectF(track_left, middle - 4, track_width, 8), 4, 4)
            if value > 0 and biggest > 0:
                painter.setBrush(QColor(color))
                painter.drawRoundedRect(QRectF(track_left, middle - 4, max(8.0, track_width * value / biggest), 8), 4, 4)

            text = self.formatter(value)
            painter.setPen(QColor(PALETTE["text"]))
            painter.drawText(QPointF(self.width() - metrics.horizontalAdvance(text), baseline), text)