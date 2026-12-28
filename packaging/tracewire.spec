# PyInstaller recipe for Tracewire.exe. Run it through build.ps1 (in the project folder), not on its own.
#
# One folder (dist\Tracewire\Tracewire.exe plus an _internal folder), not one big file: it starts faster, and
# virus scanners are much less suspicious of it than of a single self-unpacking exe. No UPX packing, for the same
# reason. Windowed: no console box. Version details come from tracewire\__init__.py, so there is one place to bump.

import re
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo,
    StringFileInfo,
    StringStruct,
    StringTable,
    VarFileInfo,
    VarStruct,
    VSVersionInfo,
)

ROOT = Path(SPECPATH).parent
PACKAGE = ROOT / "tracewire"
VERSION = re.search(r'__version__ = "([^"]+)"', (PACKAGE / "__init__.py").read_text(encoding="utf-8")).group(1)
NUMBERS = tuple(int(part) for part in (VERSION.split(".") + ["0", "0", "0"])[:4])

version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=NUMBERS, prodvers=NUMBERS, mask=0x3F, flags=0x0, OS=0x40004, fileType=0x1,
                      subtype=0x0, date=(0, 0)),
    kids=[
        StringFileInfo([StringTable("080904B0", [
            StringStruct("CompanyName", "NTcyber"),
            StringStruct("FileDescription", "Tracewire"),
            StringStruct("FileVersion", VERSION),
            StringStruct("InternalName", "Tracewire"),
            StringStruct("LegalCopyright", "Copyright (c) NTcyber"),
            StringStruct("OriginalFilename", "Tracewire.exe"),
            StringStruct("ProductName", "Tracewire"),
            StringStruct("ProductVersion", VERSION),
        ])]),
        VarFileInfo([VarStruct("Translation", [0x0809, 1200])]),   # English (United Kingdom), Unicode
    ],
)

# Scapy loads its protocol layers and Windows support by name at run time, so list them for PyInstaller.
hidden = ["scapy.all"] + collect_submodules("scapy.layers") + collect_submodules("scapy.arch.windows")

# PyInstaller adds every Qt input plugin it finds, including Qt's on-screen keyboard. Tracewire does not use it, and
# it is GPL-3.0 only, which cannot be combined with Tracewire's GPL-2.0-only licence. Leave it out, with the Qt Quick
# libraries that only it needs. If Tracewire ever uses Qt Quick or QML itself, take those names off this list.
UNWANTED = {
    "qtvirtualkeyboardplugin.dll", "qt6virtualkeyboard.dll",
    "qt6quick.dll", "qt6opengl.dll", "qt6qml.dll", "qt6qmlmeta.dll", "qt6qmlmodels.dll", "qt6qmlworkerscript.dll",
}


def wanted(entry):
    """False for a bundled file (name in the app, source, kind) that is on the UNWANTED list."""
    return entry[0].replace("\\", "/").rsplit("/", 1)[-1].lower() not in UNWANTED


a = Analysis(
    [str(ROOT / "run.py")],
    pathex=[str(ROOT)],
    datas=[(str(PACKAGE / "assets"), "tracewire/assets"), (str(ROOT / "LICENSE"), ".")] + collect_data_files("scapy"),
    hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "IPython", "pytest"],
    noarchive=False,
)
a.binaries = [entry for entry in a.binaries if wanted(entry)]
a.datas = [entry for entry in a.datas if wanted(entry)]
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Tracewire",
    icon=str(PACKAGE / "assets" / "tracewire.ico"),
    version=version_info,
    console=False,          # a desktop app: no console window
    uac_admin=False,        # starts as you; the Traffic page or the sign-in task gives administrator rights
    upx=False,
)

coll = COLLECT(exe, a.binaries, a.datas, name="Tracewire", upx=False)
