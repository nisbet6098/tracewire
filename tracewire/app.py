"""Application start-up."""

import datetime
import os
import sys
import traceback
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from . import APP_ID, APP_NAME, __version__
from .autostart import MINIMIZED, command_line
from .main_window import MainWindow
from .single_instance import SingleInstance
from .theme import build_stylesheet

ICON_FILE = Path(__file__).resolve().parent / "assets" / "tracewire.ico"


def set_app_id():
    """Tell Windows this is Tracewire (not 'python'), so the taskbar groups it and pop-ups carry its name.
    The installer gives the Start menu shortcut the same ID."""
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    except (AttributeError, OSError, ImportError):
        pass


def quiet_streams():
    """The installed Tracewire.exe has no console: give anything that prints somewhere harmless to write."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


def crash_log_path():
    from .settings import data_folder
    return data_folder() / "crash.log"


def install_crash_log(path_for=crash_log_path):
    """Write any unexpected error to crash.log in your Tracewire data folder (there is no console to show it),
    keeping the file small. Tracewire carries on where it can, as before."""
    previous = sys.excepthook

    def record(kind, value, trace):
        try:
            path = path_for()
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists() and path.stat().st_size > 512 * 1024:
                path.replace(path.with_suffix(".old.log"))
            with open(path, "a", encoding="utf-8") as handle:
                handle.write("---- %s  %s %s\n" % (datetime.datetime.now().isoformat(timespec="seconds"), APP_NAME,
                                                     __version__))
                handle.write("".join(traceback.format_exception(kind, value, trace)))
        except OSError:
            pass
        if previous is not None and previous is not sys.__excepthook__:
            previous(kind, value, trace)
        elif sys.stderr is not None:
            traceback.print_exception(kind, value, trace)

    sys.excepthook = record
    return record


def main():
    quiet_streams()
    install_crash_log()
    code = command_line(sys.argv)        # the installer setting up 'start with Windows', with no window
    if code is not None:
        return code
    set_app_id()
    start_hidden = MINIMIZED in sys.argv
    if start_hidden:
        sys.argv.remove(MINIMIZED)       # used once, so a later restart opens the window

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName("NTcyber")
    if ICON_FILE.exists():
        app.setWindowIcon(QIcon(str(ICON_FILE)))

    instance = SingleInstance(sys.argv)
    if instance.other_running:           # Tracewire is already open: it has been asked to show itself
        return 0

    app.setStyle("Fusion")
    app.setStyleSheet(build_stylesheet())
    # Hiding the window to the tray must not end the app. Tracewire quits only from the tray menu
    # (or when closing the window on a computer with no tray).
    app.setQuitOnLastWindowClosed(False)

    window = MainWindow()
    instance.show_requested.connect(window.show_from_tray)
    app.aboutToQuit.connect(instance.close)
    if not (start_hidden and window.tray.available):
        window.show()
    return app.exec()
