"""Only one Tracewire at a time.

Two copies would capture twice, write to the same databases and show two tray icons. So the first copy listens on
a private local channel. A second copy (say, from the Start menu while Tracewire already sits in the tray) asks the
first to show its window, then closes. A restart Tracewire does itself (after changing the theme, or to become
administrator) passes RESTARTED, so the new copy waits for the old one to finish closing instead of giving way.

The channel also lets a normal copy reach one started as administrator at sign-in. While running, Tracewire also
holds a named Windows mutex, which is how the installer knows to ask you to close Tracewire before updating it.
"""

import os
import re
import time

from PySide6.QtCore import QObject, Signal
from PySide6.QtNetwork import QLocalServer, QLocalSocket

from .autostart import RESTARTED

MUTEX_NAME = "NTcyber.Tracewire.Running"     # the installer's AppMutex uses the same name
SHOW = b"show\n"
WAIT_SECONDS = 20                            # how long a restarted copy waits for the old one to close


def channel_name(user=None):
    """One channel per Windows user, so two people signed in at once each get their own Tracewire."""
    user = user if user is not None else os.environ.get("USERNAME") or os.environ.get("USER") or "user"
    return "Tracewire-" + (re.sub(r"[^A-Za-z0-9_.-]", "_", user) or "user")


def _allow_foreground():
    """Let the copy already running bring its window to the front when asked (Windows otherwise only flashes it)."""
    try:
        import ctypes
        ctypes.windll.user32.AllowSetForegroundWindow(-1)    # ASFW_ANY
    except (AttributeError, OSError, ImportError):
        pass


def _hold_mutex():
    try:
        import ctypes
        return ctypes.windll.kernel32.CreateMutexW(None, False, MUTEX_NAME)
    except (AttributeError, OSError, ImportError):
        return None


def _reach(name, message, timeout_ms=1500):
    """True if a Tracewire is listening for this user. message (if any) is sent to it."""
    socket = QLocalSocket()
    socket.connectToServer(name)
    if not socket.waitForConnected(timeout_ms):
        return False
    if message:
        _allow_foreground()
        socket.write(message)
        socket.flush()
        socket.waitForBytesWritten(timeout_ms)
    socket.disconnectFromServer()
    return True


def ask_running_copy(name, timeout_ms=1500):
    """True if a Tracewire is already running for this user (and it has been asked to show its window)."""
    return _reach(name, SHOW, timeout_ms)


class SingleInstance(QObject):
    """Create it before the main window. If other_running is True, this copy should exit."""
    show_requested = Signal()

    def __init__(self, argv, name=None, parent=None, wait_seconds=WAIT_SECONDS, sleep=time.sleep):
        super().__init__(parent)
        self.name = name or channel_name()
        self.server = None
        self.mutex = None
        self.other_running = False
        restarted = RESTARTED in argv
        if restarted:
            argv.remove(RESTARTED)             # used once
            deadline = time.monotonic() + wait_seconds
            while _reach(self.name, b"") and time.monotonic() < deadline:
                sleep(0.25)                    # the copy that restarted us is still closing
        if ask_running_copy(self.name):        # another Tracewire is running: it shows itself, this one exits
            self.other_running = True
            return
        QLocalServer.removeServer(self.name)   # clears a channel left behind by a crash (no effect on Windows)
        server = QLocalServer(self)
        # So a normal copy can still reach one running as administrator (started at sign-in).
        server.setSocketOptions(QLocalServer.SocketOption.WorldAccessOption)
        if server.listen(self.name):
            server.newConnection.connect(self._connected)
            self.server = server
        self.mutex = _hold_mutex()             # if listening failed, Tracewire still runs, as before

    def _connected(self):
        while self.server is not None and self.server.hasPendingConnections():
            socket = self.server.nextPendingConnection()
            socket.readyRead.connect(lambda s=socket: self._read(s))
            socket.disconnected.connect(socket.deleteLater)
            if socket.bytesAvailable():
                self._read(socket)

    def _read(self, socket):
        if bytes(socket.readAll()).strip() == SHOW.strip():
            self.show_requested.emit()

    def close(self):
        if self.server is not None:
            self.server.close()
            self.server = None
