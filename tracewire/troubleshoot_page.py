"""The Troubleshoot page: pick what is wrong, and Tracewire checks the path step by step and says what it found,
what that means and what to try. The checks live in troubleshoot.py; they run on a background thread so the window
stays responsive. Nothing is ever changed: fixes are suggestions."""

import html
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import troubleshoot
from .theme import PALETTE

POLL_MS = 200
STATUS_COLOURS = {"pass": "ok", "warn": "warn", "fail": "bad", "info": "muted", "skip": "faint"}


def result_html(result):
    """The result as simple HTML: the conclusion, then each step."""
    e = html.escape
    status, headline, detail = result["conclusion"]
    out = ["<html><body style='color:%s;'>" % PALETTE["text"],
           "<h2 style='color:%s; margin-bottom:2px;'>%s</h2>" % (PALETTE[STATUS_COLOURS[status]], e(headline)),
           "<p>%s</p>" % e(detail)]
    for number, item in enumerate(result["steps"], 1):
        colour = PALETTE[STATUS_COLOURS[item["status"]]]
        out.append("<h3 style='margin-top:14px; margin-bottom:2px;'>%d. %s "
                   "<span style='color:%s;'>&nbsp;%s</span></h3>"
                   % (number, e(item["name"]), colour, e(troubleshoot.STATUS_TEXT[item["status"]])))
        out.append("<p style='margin:2px 0;'><span style='color:%s;'>Found:</span> %s</p>"
                   % (PALETTE["muted"], e(item["found"])))
        if item["meaning"]:
            out.append("<p style='margin:2px 0;'><span style='color:%s;'>What it means:</span> %s</p>"
                       % (PALETTE["muted"], e(item["meaning"])))
        if item["fixes"]:
            out.append("<p style='margin:4px 0 0 0; color:%s;'>Things to try:</p><ul style='margin-top:0;'>%s</ul>"
                       % (PALETTE["muted"], "".join("<li>%s</li>" % e(fix) for fix in item["fixes"])))
    out.append("<p style='color:%s; margin-top:16px;'>Checks took %.1f seconds. Tracewire only tested and read; it "
               "changed nothing.</p></body></html>" % (PALETTE["faint"], result["took"]))
    return "\n".join(out)


class TroubleshootPage(QWidget):
    def __init__(self, latency_monitor=None, parent=None):
        super().__init__(parent)
        self.latency_monitor = latency_monitor  # evidence for the slow / Wi-Fi / choppy checks
        self.symptom = troubleshoot.SYMPTOMS[0][0]
        self.result = None
        self._worker = None
        self._outcome = None
        self._progress = ""
        self._lock = threading.Lock()

        heading = QLabel("Troubleshoot")
        heading.setObjectName("pageTitle")
        sub = QLabel("Find out why something is not working, step by step")
        sub.setObjectName("pageSub")

        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 16, 20, 16)
        card_layout.setSpacing(8)
        title = QLabel("What is wrong?")
        title.setObjectName("cardTitle")
        card_layout.addWidget(title)

        self.symptom_group = QButtonGroup(self)
        symptom_rows = [QHBoxLayout(), QHBoxLayout()]
        for row in symptom_rows:
            row.setSpacing(10)
        self.symptom_buttons = {}
        for position, (key, text, tip) in enumerate(troubleshoot.SYMPTOMS):
            symptom_row = symptom_rows[0 if position < 3 else 1]
            button = QPushButton(text)
            button.setObjectName("toggle")
            button.setCheckable(True)
            button.setToolTip(tip)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda _checked=False, chosen=key: self._choose(chosen))
            self.symptom_group.addButton(button)
            self.symptom_buttons[key] = button
            symptom_row.addWidget(button)
        for row in symptom_rows:
            row.addStretch(1)
            card_layout.addLayout(row)

        self.description = QLabel("")
        self.description.setObjectName("pageSub")
        self.description.setWordWrap(True)
        card_layout.addWidget(self.description)

        self.site_box = QLineEdit()
        self.site_box.setPlaceholderText("Website address, for example bbc.co.uk")
        self.site_box.returnPressed.connect(self._run)
        self.run_button = QPushButton("Run checks")
        self.run_button.setObjectName("toggle")
        self.run_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.run_button.clicked.connect(self._run)
        self.copy_button = QPushButton("Copy report")
        self.copy_button.setObjectName("toggle")
        self.copy_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.copy_button.setToolTip("Copy the results as text, for your notes, a ticket or your provider's support.")
        self.copy_button.clicked.connect(self._copy)
        run_row = QHBoxLayout()
        run_row.setSpacing(10)
        run_row.addWidget(self.site_box, 1)
        run_row.addWidget(self.run_button)
        run_row.addWidget(self.copy_button)
        card_layout.addLayout(run_row)
        self.status = QLabel("")
        self.status.setObjectName("pageSub")
        self.status.setWordWrap(True)
        card_layout.addWidget(self.status)

        self.results = QTextBrowser()
        self.results.setOpenLinks(False)
        self.results.setStyleSheet("QTextBrowser { background: %(panel)s; border: 1px solid %(line)s; "
                                   "border-radius: 8px; padding: 12px; }" % PALETTE)

        note = QLabel(
            "Checks go from this computer outwards; the first problem found is the most likely cause, because "
            "everything after it depends on it. They contact your router, Cloudflare and Google (1.1.1.1, 8.8.8.8, "
            "www.google.com), Microsoft's connection test (the one Windows uses) and the site you type in. The "
            "slow, Wi-Fi and choppy checks read what Tracewire already measures, your saved speed tests, the Wi-Fi "
            "link and Windows' Wi-Fi log. Nothing is changed: every fix is for you to decide.")
        note.setObjectName("pageSub")
        note.setWordWrap(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(4)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(10)
        layout.addWidget(card)
        layout.addSpacing(10)
        layout.addWidget(self.results, 1)
        layout.addSpacing(6)
        layout.addWidget(note)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll)
        self._choose(self.symptom)
        self._show_empty()

    # ---- choosing and running ----

    def _choose(self, key):
        self.symptom = key
        for name, button in self.symptom_buttons.items():
            button.setChecked(name == key)
        self.description.setText(dict((k, tip) for k, _t, tip in troubleshoot.SYMPTOMS)[key])
        self.site_box.setVisible(key == "website")
        if key == "website":
            self.site_box.setFocus()

    def _run(self):
        if self._worker is not None:
            return
        site = self.site_box.text().strip() if self.symptom == "website" else ""
        if self.symptom == "website":
            _host, problem = troubleshoot.clean_site(site)
            if problem:
                self.status.setText(problem)
                self.status.setStyleSheet("color: %s;" % PALETTE["warn"])
                return
        self.status.setStyleSheet("color: %s;" % PALETTE["muted"])
        self.status.setText("Starting...")
        self.run_button.setEnabled(False)
        self.run_button.setText("Checking...")
        for button in self.symptom_buttons.values():
            button.setEnabled(False)
        self._outcome = None
        symptom = self.symptom
        # The checks run on another thread, so they get a frozen copy of the latency monitor to read.
        snapshot = self.latency_monitor.snapshot() if self.latency_monitor is not None else None
        self._worker = threading.Thread(target=self._work, args=(symptom, site, snapshot), name="troubleshoot",
                                        daemon=True)
        self._worker.start()
        self.timer.start(POLL_MS)

    def _say(self, text):
        with self._lock:
            self._progress = text

    def _work(self, symptom, site, snapshot):
        try:
            outcome = troubleshoot.run(symptom, site=site, say=self._say, monitor=snapshot)
        except Exception as problem:  # the checks must never crash the app
            outcome = {"error": "The checks stopped unexpectedly: %s" % problem}
        with self._lock:
            self._outcome = outcome

    def _poll(self):
        with self._lock:
            outcome, progress = self._outcome, self._progress
        if outcome is None:
            self.status.setText(progress + "...")
            return
        self.timer.stop()
        self._worker = None
        self.run_button.setEnabled(True)
        self.run_button.setText("Run checks")
        for button in self.symptom_buttons.values():
            button.setEnabled(True)
        if "error" in outcome:
            self.status.setText(outcome["error"])
            self.status.setStyleSheet("color: %s;" % PALETTE["bad"])
            return
        self.result = outcome
        self.status.setText("")
        self.results.setHtml(result_html(outcome))

    def _show_empty(self):
        self.results.setHtml("<p style='color:%s;'>Pick what is wrong above and press Run checks. Results appear "
                             "here, with the most likely cause first.</p>" % PALETTE["muted"])

    def _copy(self):
        if self.result is None:
            self.status.setText("Run the checks first.")
            return
        QGuiApplication.clipboard().setText(troubleshoot.report_text(self.result))
        self.status.setText("Report copied to the clipboard.")
        self.status.setStyleSheet("color: %s;" % PALETTE["ok"])
