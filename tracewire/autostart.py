"""Starting Tracewire when you sign in to Windows. No Qt code in here.

Live packet capture needs administrator rights, and Windows will not start an administrator program from the
ordinary 'Run' list at sign-in. So Tracewire uses a Windows Task Scheduler task instead, set to 'run with highest
privileges' at your sign-in: Tracewire then starts in the tray, already able to capture, with no UAC prompt.

The task is written out in full (as XML) because the quick 'schtasks' defaults are wrong for a monitor on a
laptop: they would not start it on battery, would stop it if you unplug, would end it after 72 hours, and would
run it at low priority. Creating or removing the task needs administrator rights, so when Tracewire is not
running as administrator, Windows shows its normal permission prompt.

This only works for the installed Tracewire.exe: a task pointing at 'python run.py' would break as soon as the
source folder moved.
"""

import ntpath
import os
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

TASK_NAME = "Tracewire"
MINIMIZED = "--minimized"           # start in the tray without opening the window
SET_AUTOSTART = "--set-autostart"   # used by the installer: Tracewire.exe --set-autostart on|off, then exits
RESTARTED = "--restarted"           # a copy Tracewire started itself: wait for the old one to close first
_NO_WINDOW = 0x08000000             # CREATE_NO_WINDOW


def installed_exe():
    """The path of the installed Tracewire.exe, or '' when running from source."""
    if getattr(sys, "frozen", False):
        return os.path.abspath(sys.executable)
    return ""


def current_user():
    """DOMAIN\\name of the person signed in, as Task Scheduler wants it."""
    name = os.environ.get("USERNAME", "")
    domain = os.environ.get("USERDOMAIN", "")
    return "%s\\%s" % (domain, name) if domain and name else name


def task_xml(exe, user):
    """The task: at this user's sign-in (after 15 seconds, so the tray is ready), start Tracewire minimised,
    with highest privileges, on battery too, never stopped by Task Scheduler, at normal priority."""
    folder = escape(ntpath.dirname(exe))      # Windows path rules, whatever system builds the text
    exe, user = escape(exe), escape(user)
    return """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Tracewire</Author>
    <Description>Starts Tracewire in the tray when you sign in, so it can watch your network straight away.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%(user)s</UserId>
      <Delay>PT15S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>%(user)s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"%(exe)s"</Command>
      <Arguments>%(minimized)s</Arguments>
      <WorkingDirectory>%(folder)s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
""" % {"exe": exe, "user": user, "folder": folder, "minimized": MINIMIZED}


def schtasks_path():
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "schtasks.exe")


def create_arguments(xml_path):
    return ["/Create", "/TN", TASK_NAME, "/XML", xml_path, "/F"]


def delete_arguments():
    return ["/Delete", "/TN", TASK_NAME, "/F"]


def write_xml(exe, user, folder=None):
    """Save the task to a temporary file (Task Scheduler reads it as UTF-16). Returns its path."""
    handle, path = tempfile.mkstemp(prefix="tracewire-task-", suffix=".xml", dir=folder)
    with os.fdopen(handle, "w", encoding="utf-16") as stream:
        stream.write(task_xml(exe, user))
    return path


def _run(arguments, runner=None):
    """Run schtasks directly (Tracewire is administrator). Returns its exit code."""
    runner = runner or subprocess.run
    try:
        done = runner([schtasks_path()] + arguments, capture_output=True, timeout=30,
                      creationflags=_NO_WINDOW if os.name == "nt" else 0)
    except (OSError, subprocess.SubprocessError):
        return -1
    return done.returncode


def is_enabled(runner=None):
    """True when the sign-in task exists. Reading it does not need administrator rights."""
    if os.name != "nt" and runner is None:
        return False
    return _run(["/Query", "/TN", TASK_NAME], runner) == 0


def run_elevated(program, arguments, shell32=None, kernel32=None, timeout_ms=30000):
    """Start a program through the Windows permission prompt and wait for it.
    Returns its exit code, or None if you chose No (or Windows refused)."""
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE),
                    ("hProcess", wintypes.HANDLE)]

    shell32 = shell32 or ctypes.windll.shell32
    kernel32 = kernel32 or ctypes.windll.kernel32
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x00000040          # SEE_MASK_NOCLOSEPROCESS: give back the process so we can wait for it
    info.lpVerb = "runas"
    info.lpFile = program
    info.lpParameters = subprocess.list2cmdline(arguments)
    info.nShow = 0                   # SW_HIDE: schtasks has nothing to show
    if not shell32.ShellExecuteExW(ctypes.byref(info)) or not info.hProcess:
        return None
    try:
        kernel32.WaitForSingleObject(info.hProcess, timeout_ms)
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        kernel32.CloseHandle(info.hProcess)


def set_enabled(on, exe=None, admin=None, runner=None, elevate=None):
    """Turn starting at sign-in on or off. Returns (done, message)."""
    if os.name != "nt" and runner is None:
        return False, "Starting with Windows only works on Windows."
    exe = exe if exe is not None else installed_exe()
    if on and not exe:
        return False, "This works in the installed Tracewire (Tracewire.exe), not when running from source."
    if admin is None:
        from .capture import is_admin
        admin = is_admin()
    xml_path = write_xml(exe, current_user()) if on else ""
    arguments = create_arguments(xml_path) if on else delete_arguments()
    try:
        if admin:
            code = _run(arguments, runner)
        else:
            code = (elevate or run_elevated)(schtasks_path(), arguments)
    finally:
        if xml_path:
            try:
                os.unlink(xml_path)
            except OSError:
                pass
    if code is None:
        return False, "Nothing was changed: Windows did not get permission."
    if code != 0:
        if not on and not is_enabled(runner):
            return True, "Tracewire will not start with Windows."     # it was already gone
        return False, "Windows could not %s the start-up task (code %d)." % ("create" if on else "remove", code)
    if on:
        return True, "Tracewire will start in the tray when you sign in, with live capture on."
    return True, "Tracewire will not start with Windows."


def command_line(argv):
    """The installer runs 'Tracewire.exe --set-autostart on' (or off). Returns an exit code, or None when the
    argument is not there (start normally)."""
    if SET_AUTOSTART not in argv:
        return None
    position = argv.index(SET_AUTOSTART)
    choice = argv[position + 1].lower() if position + 1 < len(argv) else ""
    if choice not in ("on", "off"):
        return 2
    done, _message = set_enabled(choice == "on")
    return 0 if done else 1
