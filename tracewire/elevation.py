"""Restarting Tracewire as administrator, through the normal Windows UAC prompt. No Qt code in here.

Packet capture (the Traffic page) needs administrator rights. Instead of closing Tracewire and starting it again
from an Administrator terminal, the Traffic page has a button that asks Windows to start a new copy as
administrator. The new copy is started first; this copy only closes once Windows says that worked. If you choose
No in the Windows prompt, nothing changes and Tracewire carries on as it was.
"""

import os
import subprocess
import sys

from .autostart import MINIMIZED, RESTARTED
from .capture import is_admin

OPEN_TRAFFIC = "--open-traffic"   # tells the new copy to open on the Traffic page

_SW_SHOWNORMAL = 1
_CANCELLED = 5        # what Windows returns when you choose No in the UAC prompt (access denied)
_ERRORS = {
    0: "Windows ran out of memory.",
    2: "The program file was not found.",
    3: "The program's folder was not found.",
    8: "Windows ran out of memory.",
    11: "The program file is damaged.",
    26: "Windows is busy sharing a file. Try again in a moment.",
    31: "Windows has no program set to open it.",
    32: "A file Windows needs was not found.",
}


def can_restart():
    """True on Windows when Tracewire is not already running as administrator."""
    return os.name == "nt" and not is_admin()


def relaunch_command(extra=()):
    """(program, parameters, folder) that start this same copy of Tracewire again.
    When run from source, the script path is made absolute so the new copy finds it whatever its folder."""
    program = sys.executable
    if getattr(sys, "frozen", False):   # a packaged Tracewire.exe (after the installer step)
        arguments = list(sys.argv[1:])
    else:                               # python run.py
        arguments = [os.path.abspath(sys.argv[0])] + list(sys.argv[1:])
    # The new copy waits for this one to close (only one Tracewire runs at a time) and opens its window.
    arguments = [argument for argument in arguments if argument not in (OPEN_TRAFFIC, RESTARTED, MINIMIZED)]
    arguments += [RESTARTED] + list(extra)
    return program, subprocess.list2cmdline(arguments), os.getcwd()


def restart_as_admin(extra=(OPEN_TRAFFIC,), shell32=None):
    """Ask Windows to start Tracewire as administrator. Returns (started, message).
    started is True once Windows has accepted; the caller should then close this copy."""
    if os.name != "nt" and shell32 is None:
        return False, "Restarting as administrator only works on Windows."
    program, parameters, folder = relaunch_command(extra)
    if shell32 is None:
        import ctypes
        shell32 = ctypes.windll.shell32
    try:
        result = int(shell32.ShellExecuteW(None, "runas", program, parameters, folder, _SW_SHOWNORMAL))
    except Exception as problem:
        return False, "Windows could not start Tracewire as administrator: %s" % problem
    if result > 32:
        return True, "Starting Tracewire as administrator..."
    if result == _CANCELLED:
        return False, "You chose No in the Windows prompt, so Tracewire carries on without administrator rights."
    return False, "Windows could not start Tracewire as administrator. %s (code %d)" % (
        _ERRORS.get(result, "Something went wrong."), result)
