"""The Overview page: live speeds, a two-minute graph, session totals and peaks."""

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from .formatting import format_bytes, format_rate
from .monitor import RateSampler
from .widgets import TrafficChart


class OverviewPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.sampler = RateSampler()
        self.peak_down = 0.0
        self.peak_up = 0.0

        heading = QLabel("Overview")
        heading.setObjectName("pageTitle")
        sub = QLabel("Live traffic at a glance")
        sub.setObjectName("pageSub")

        # Two big speed cards
        down_card, self.down_number, self.down_unit = self._speed_card("Download", "bigDown")
        up_card, self.up_number, self.up_unit = self._speed_card("Upload", "bigUp")
        speed_row = QHBoxLayout()
        speed_row.setSpacing(16)
        speed_row.addWidget(down_card, 1)
        speed_row.addWidget(up_card, 1)

        # Chart card
        chart_card = QFrame()
        chart_card.setObjectName("card")
        chart_layout = QVBoxLayout(chart_card)
        chart_layout.setContentsMargins(20, 16, 20, 12)
        chart_title = QLabel("Network speed")
        chart_title.setObjectName("cardTitle")
        chart_hint = QLabel("Cyan is download, purple is upload. Last 2 minutes.")
        chart_hint.setObjectName("pageSub")
        self.chart = TrafficChart()
        chart_layout.addWidget(chart_title)
        chart_layout.addWidget(chart_hint)
        chart_layout.addWidget(self.chart, 1)

        # Four small stat cards
        down_total_card, self.downloaded_value = self._stat_card("Downloaded this session")
        up_total_card, self.uploaded_value = self._stat_card("Uploaded this session")
        peak_down_card, self.peak_down_value = self._stat_card("Fastest download")
        peak_up_card, self.peak_up_value = self._stat_card("Fastest upload")
        stat_row = QHBoxLayout()
        stat_row.setSpacing(16)
        for card in (down_total_card, up_total_card, peak_down_card, peak_up_card):
            stat_row.addWidget(card, 1)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(16)
        layout.addLayout(speed_row)
        layout.addSpacing(12)
        layout.addWidget(chart_card, 1)
        layout.addSpacing(12)
        layout.addLayout(stat_row)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1000)
        self.refresh()

    @staticmethod
    def _speed_card(caption, number_name):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(2)

        caption_label = QLabel(caption)
        caption_label.setObjectName("statCaption")
        number = QLabel("0")
        number.setObjectName(number_name)
        unit = QLabel("bps")
        unit.setObjectName("bigUnit")

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(number)
        row.addWidget(unit, 0, Qt.AlignmentFlag.AlignBottom)
        row.addStretch(1)

        layout.addWidget(caption_label)
        layout.addLayout(row)
        return card, number, unit

    @staticmethod
    def _stat_card(caption):
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(2)

        caption_label = QLabel(caption)
        caption_label.setObjectName("statCaption")
        value = QLabel("0 B")
        value.setObjectName("statValue")

        layout.addWidget(caption_label)
        layout.addWidget(value)
        return card, value

    def refresh(self):
        down, up = self.sampler.sample()
        self.peak_down = max(self.peak_down, down)
        self.peak_up = max(self.peak_up, up)

        number, unit = format_rate(down)
        self.down_number.setText(number)
        self.down_unit.setText(unit)
        number, unit = format_rate(up)
        self.up_number.setText(number)
        self.up_unit.setText(unit)

        self.downloaded_value.setText(format_bytes(self.sampler.total_down))
        self.uploaded_value.setText(format_bytes(self.sampler.total_up))
        self.peak_down_value.setText("%s %s" % format_rate(self.peak_down))
        self.peak_up_value.setText("%s %s" % format_rate(self.peak_up))

        self.chart.add_sample(down, up)