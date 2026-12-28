"""The Tools pages (Network tools, Web checks, Wi-Fi tools): pick a tool on the left and use it in a console on the
right. Each tool keeps its own console, so switching between tools does not lose the output. See net_tools.py for
how commands are built and what is refused."""

import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, Qt, Signal
from PySide6.QtGui import QFont, QGuiApplication, QTextCursor
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from . import net_tools as T
from .settings import Settings
from .theme import PALETTE

KEY_HISTORY = "tool_history"
MAX_LINES = 5000
_gateway = {"address": None}


def gateway():
    """Your router's address, read once from Windows' routing table (for presets like 'Your router')."""
    if _gateway["address"] is None:
        try:
            _gateway["address"] = T.default_gateway()
        except Exception:
            _gateway["address"] = ""
    return _gateway["address"]


def split_lines(partial, text):
    """(complete lines, what is left over) when more output arrives: a line split across two reads stays whole."""
    text = (partial + text).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    return lines[:-1], lines[-1]


class _Lines(QObject):
    line = Signal(str)
    done = Signal(int)


class ArgumentBox(QLineEdit):
    """The command line: Enter runs it; Up and Down go through this tool's recent commands."""
    submitted = Signal()

    def __init__(self, history, parent=None):
        super().__init__(parent)
        self.history = history
        self.position = -1

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.position = -1
            self.submitted.emit()
            return
        if event.key() == Qt.Key.Key_Up and self.history:
            self.position = min(self.position + 1, len(self.history) - 1)
            self.setText(self.history[self.position])
            return
        if event.key() == Qt.Key.Key_Down and self.history:
            self.position = max(self.position - 1, -1)
            self.setText(self.history[self.position] if self.position >= 0 else "")
            return
        super().keyPressEvent(event)


class ToolConsole(QWidget):
    """One tool: what it does, quick buttons, a command line and its output."""

    def __init__(self, tool, settings, parent=None):
        super().__init__(parent)
        self.tool = tool
        self.settings = settings
        self.process = None
        self.thread_stop = None
        self.started = 0.0
        self.partial = ""        # the end of the output that is not a whole line yet
        self.encoding = T.console_encoding()
        self.lines = _Lines()
        self.lines.line.connect(self._append)
        self.lines.done.connect(self._native_done)

        title = QLabel(tool["name"])
        title.setObjectName("cardTitle")
        about = QLabel(tool["about"])
        about.setObjectName("pageSub")
        about.setWordWrap(True)
        presets = QHBoxLayout()
        presets.setSpacing(6)
        for label, text in tool["presets"]:
            button = self._button(label)
            button.setToolTip(T.display_command(tool, text, "your router"))
            button.clicked.connect(lambda _c=False, t=text: self.run_preset(t))
            presets.addWidget(button)
        presets.addStretch(1)

        mono = QFont("Consolas")
        mono.setStyleHint(QFont.StyleHint.Monospace)
        prompt = QLabel("> %s" % T.display_command(tool, "").strip())
        prompt.setFont(mono)
        prompt.setStyleSheet("color: %s;" % PALETTE["accent"])
        history = settings.get(KEY_HISTORY, {})
        self.args = ArgumentBox(list(history.get(tool["key"], [])) if isinstance(history, dict) else [])
        self.args.setFont(mono)
        self.args.setPlaceholderText("arguments, then Enter (Up/Down for recent ones)")
        self.args.submitted.connect(self.run)
        self.run_button = self._button("Run")
        self.run_button.clicked.connect(self.run)
        self.stop_button = self._button("Stop")
        self.stop_button.clicked.connect(self.stop)
        self.stop_button.setEnabled(False)
        command = QHBoxLayout()
        command.setSpacing(6)
        command.addWidget(prompt)
        command.addWidget(self.args, 1)
        command.addWidget(self.run_button)
        command.addWidget(self.stop_button)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setFont(mono)
        self.output.setMaximumBlockCount(MAX_LINES)
        self.output.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.output.setStyleSheet("QPlainTextEdit { background: %(bg)s; color: %(text)s; border: 1px solid %(line)s; "
                                  "border-radius: 6px; padding: 6px; }" % PALETTE)
        self.status = QLabel("Ready.")
        self.status.setObjectName("pageSub")
        clear = self._button("Clear")
        clear.clicked.connect(self.output.clear)
        copy = self._button("Copy")
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.output.toPlainText()))
        save = self._button("Save...")
        save.clicked.connect(self._save)
        bottom = QHBoxLayout()
        bottom.addWidget(self.status, 1)
        for button in (clear, copy, save):
            bottom.addWidget(button)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 0, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(title)
        layout.addWidget(about)
        layout.addLayout(presets)
        layout.addLayout(command)
        layout.addWidget(self.output, 1)
        layout.addLayout(bottom)

    @staticmethod
    def _button(text):
        button = QPushButton(text)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        return button

    # ---- running ----

    @property
    def running(self):
        return self.process is not None or self.thread_stop is not None

    def run_preset(self, text):
        self.args.setText(T.fill(text, gateway()) if "{gateway}" in text else text)
        self.run()

    def run(self):
        if self.running:
            self.status.setText("Still running: press Stop first.")
            return
        text = self.args.text()
        try:
            if self.tool["program"] is None:
                T.split_arguments(text)           # quick check before starting
                self._start_native(text)
            else:
                program, args = T.build_command(self.tool, text, gateway() if "{gateway}" in text else "")
                self._start_process(program, args, text)
        except T.ToolRefused as problem:
            self._append("> %s" % T.display_command(self.tool, text))
            self._append(str(problem))
            self._append("")
            self.status.setText("Not run.")
            return
        history = self.settings.get(KEY_HISTORY, {})
        history = history if isinstance(history, dict) else {}
        history[self.tool["key"]] = T.remember(history.get(self.tool["key"], []), text)
        self.settings.set(KEY_HISTORY, history)
        self.args.history = history[self.tool["key"]]

    def _start_process(self, program, args, text):
        self._append("> %s" % T.display_command(self.tool, text))
        process = QProcess(self)
        process.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        process.readyReadStandardOutput.connect(self._read)
        process.finished.connect(self._finished)
        process.errorOccurred.connect(self._error)
        self.process = process
        self.started = time.time()
        self._busy(True)
        process.start(program, args)          # the program itself, with its arguments: no shell
        process.closeWriteChannel()           # no keyboard input: 'nslookup' or 'netsh' on their own end instead of waiting

    def _read(self):
        if self.process is None:
            return
        data = bytes(self.process.readAllStandardOutput())
        complete, self.partial = split_lines(self.partial, data.decode(self.encoding, errors="replace"))
        for line in complete:
            self._append(line)

    def _finished(self, code, _status=None):
        self._read()
        if self.partial:
            self._append(self.partial)
            self.partial = ""
        seconds = time.time() - self.started
        self._append("")
        self.status.setText("Finished in %.1f s%s." % (seconds, "" if code == 0 else " (exit code %d)" % code))
        self.process = None
        self._busy(False)

    def _error(self, error):
        if self.process is not None and error == QProcess.ProcessError.FailedToStart:
            self._append("Could not start %s." % self.tool["program"])
            self.process = None
            self._busy(False)
            self.status.setText("Not run.")

    def _start_native(self, text):
        self._append("> %s" % T.display_command(self.tool, text))
        stop = threading.Event()
        self.thread_stop = stop
        self.started = time.time()
        self._busy(True)
        function = T.NATIVE[self.tool["key"]]

        def work():
            try:
                code = function(T.fill(text, gateway()) if "{gateway}" in text else text, self.lines.line.emit,
                                stop.is_set)
            except T.ToolRefused as problem:
                self.lines.line.emit(str(problem))
                code = 1
            except Exception as problem:   # a tool must never stop the app
                self.lines.line.emit("Something went wrong: %s" % problem)
                code = 1
            self.lines.done.emit(code)

        threading.Thread(target=work, daemon=True).start()

    def _native_done(self, code):
        self._append("")
        self.status.setText("Finished in %.1f s%s." % (time.time() - self.started, "" if code == 0 else
                                                        " (with problems)"))
        self.thread_stop = None
        self._busy(False)

    def stop(self):
        if self.process is not None:
            self.process.kill()
            self._append("Stopped.")
        if self.thread_stop is not None:
            self.thread_stop.set()

    def _busy(self, busy):
        self.run_button.setEnabled(not busy)
        self.stop_button.setEnabled(busy)
        if busy:
            self.status.setText("Running... (Stop ends it)")

    # ---- output ----

    def _append(self, line):
        self.output.appendPlainText(line)
        self.output.moveCursor(QTextCursor.MoveOperation.End)

    def _save(self):
        name = "%s %s.txt" % (self.tool["name"], time.strftime("%Y-%m-%d %H%M"))
        path, _filter = QFileDialog.getSaveFileName(self, "Save output", str(Path.home() / "Documents" / name),
                                                    "Text (*.txt)")
        if path:
            try:
                Path(path).write_text(self.output.toPlainText(), encoding="utf-8")
                self.status.setText("Saved to %s" % path)
            except OSError as problem:
                self.status.setText("Could not save: %s" % problem)


class ToolsPage(QWidget):
    """One Tools page (a category): the tools on the left, the chosen tool's console on the right."""

    def __init__(self, category, parent=None):
        super().__init__(parent)
        heading = QLabel(category)
        heading.setObjectName("pageTitle")
        sub = QLabel(T.CATEGORIES[category])
        sub.setObjectName("pageSub")
        settings = Settings()
        self.list = QListWidget()
        self.list.setFixedWidth(220)
        self.list.setStyleSheet("QListWidget { background: %(panel)s; border: 1px solid %(line)s; border-radius: 8px; "
                                "padding: 4px; } QListWidget::item { padding: 8px; border-radius: 6px; } "
                                "QListWidget::item:selected { background: %(panel_alt)s; color: %(text)s; }" % PALETTE)
        self.consoles = QStackedWidget()
        for tool in T.tools_in(category):
            item = QListWidgetItem(tool["name"])
            item.setToolTip(tool["about"])
            self.list.addItem(item)
            self.consoles.addWidget(ToolConsole(tool, settings))
        self.list.currentRowChanged.connect(self.consoles.setCurrentIndex)
        self.list.setCurrentRow(0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self.list)
        splitter.addWidget(self.consoles)
        splitter.setChildrenCollapsible(False)
        splitter.setStretchFactor(1, 1)
        note = QLabel("Read-only, like the rest of Tracewire: options that change your network are refused, and "
                      "only the tool you picked runs (there is no shell, so nothing else can be chained on).")
        note.setObjectName("pageSub")
        note.setWordWrap(True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(6)
        layout.addWidget(heading)
        layout.addWidget(sub)
        layout.addSpacing(10)
        layout.addWidget(splitter, 1)
        layout.addWidget(note)
