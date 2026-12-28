"""Tracewire look and feel: colour themes and one application-wide Qt stylesheet. No widgets in here.

The chosen theme is read from your saved settings once, when the app starts, so every page paints with the same
colours. Changing the theme in Settings saves it and restarts Tracewire."""

DEFAULT_THEME = "blue"

# Every theme has exactly these colours.
THEMES = {
    "blue": {
        "bg": "#0a1322", "rail": "#070e1b", "panel": "#111e34", "panel_alt": "#172843", "row_alt": "#0e1a2f",
        "line": "#243653", "text": "#e8eefb", "muted": "#97a8c4", "faint": "#64769a", "accent": "#ff7a29",
        "inbound": "#3dd6f5", "outbound": "#a393ff", "ok": "#3ddc97", "warn": "#ffc24d", "bad": "#ff6b6b",
    },
    "crimson": {
        "bg": "#0b0708", "rail": "#060304", "panel": "#161012", "panel_alt": "#25171a", "row_alt": "#100b0c",
        "line": "#3b2327", "text": "#f6eaeb", "muted": "#bb9a9f", "faint": "#7f6368", "accent": "#ff2d44",
        "inbound": "#ff5468", "outbound": "#ffb27a", "ok": "#3ddc97", "warn": "#ffc24d", "bad": "#ff8a8a",
    },
    "matrix": {
        "bg": "#020804", "rail": "#010502", "panel": "#07140b", "panel_alt": "#0c2214", "row_alt": "#051009",
        "line": "#14391f", "text": "#c9ffda", "muted": "#6fc78d", "faint": "#41895a", "accent": "#00ff6a",
        "inbound": "#19ff7a", "outbound": "#00d9c0", "ok": "#19ff7a", "warn": "#e6ff3d", "bad": "#ff4d4d",
    },
    "amber": {
        "bg": "#0a0700", "rail": "#050300", "panel": "#161005", "panel_alt": "#261b08", "row_alt": "#100b03",
        "line": "#3d2c0e", "text": "#ffe9bf", "muted": "#c9a460", "faint": "#8a6d36", "accent": "#ffb000",
        "inbound": "#ffb000", "outbound": "#ff6a3d", "ok": "#a6e22e", "warn": "#ffd84d", "bad": "#ff5555",
    },
    "violet": {
        "bg": "#0d0a1a", "rail": "#080614", "panel": "#161230", "panel_alt": "#221c47", "row_alt": "#110e26",
        "line": "#352d66", "text": "#ede9fb", "muted": "#a9a1d2", "faint": "#7068a2", "accent": "#b57bff",
        "inbound": "#5ee0ff", "outbound": "#ff8ad8", "ok": "#3ddc97", "warn": "#ffc24d", "bad": "#ff6b6b",
    },
    "daylight": {
        "bg": "#f3f6fb", "rail": "#e4eaf4", "panel": "#ffffff", "panel_alt": "#e8eef8", "row_alt": "#f6f8fc",
        "line": "#cbd5e6", "text": "#15233b", "muted": "#4f607d", "faint": "#66768f", "accent": "#e8590c",
        "inbound": "#0a8fb8", "outbound": "#6a4fe0", "ok": "#12996a", "warn": "#a8680f", "bad": "#d6393a",
    },
}

THEME_ORDER = ["blue", "crimson", "matrix", "amber", "violet", "daylight"]

THEME_LABELS = {
    "blue": ("Tracewire Blue", "The default"),
    "crimson": ("Crimson", "Red and black"),
    "matrix": ("Matrix", "Green and black, terminal font"),
    "amber": ("Amber Terminal", "Amber and black, terminal font"),
    "violet": ("Violet Night", "Deep purple"),
    "daylight": ("Daylight", "A light theme"),
}

_NORMAL_FONT = '"Segoe UI", "SF Pro Text", "Inter", sans-serif'
_TERMINAL_FONT = '"Cascadia Mono", "Consolas", "Courier New", monospace'
FONTS = {"matrix": _TERMINAL_FONT, "amber": _TERMINAL_FONT}

# Optional accent colour that replaces the theme's own (the highlight on buttons, selections and some charts).
ACCENTS = {
    "Theme default": "",
    "Orange": "#ff7a29",
    "Blue": "#3d8bff",
    "Red": "#ff3b4a",
    "Green": "#19e07a",
    "Purple": "#b57bff",
    "Yellow": "#ffc24d",
    "Pink": "#ff6bb5",
}


def make_palette(theme, accent=""):
    """The colours for a theme, with the chosen accent colour applied. Unknown names fall back to the default."""
    palette = dict(THEMES.get(theme) or THEMES[DEFAULT_THEME])
    if ACCENTS.get(accent):
        palette["accent"] = ACCENTS[accent]
    return palette


def _saved_choice():
    """The theme and accent saved in settings. Any problem reading them just means the default look."""
    try:
        from .settings import Settings

        settings = Settings()
        theme, accent = settings.get("theme", DEFAULT_THEME), settings.get("accent", "")
    except Exception:
        return DEFAULT_THEME, ""
    return (theme if theme in THEMES else DEFAULT_THEME), (accent if accent in ACCENTS else "")


CURRENT_THEME, CURRENT_ACCENT = _saved_choice()
PALETTE = make_palette(CURRENT_THEME, CURRENT_ACCENT)

# Colours are written as %name% and filled in from PALETTE by build_stylesheet().
_STYLESHEET = """
QMainWindow {
    background: %bg%;
}
QWidget {
    color: %text%;
    font-family: %font%;
    font-size: 14px;
}
QStatusBar {
    background: %rail%;
    color: %muted%;
    border-top: 1px solid %line%;
}

/* ---- Sidebar ---- */
QFrame#sidebar {
    background: %rail%;
    border-right: 1px solid %line%;
}
QLabel#brandName {
    font-size: 18px;
    font-weight: 600;
}
QLabel#brandTag {
    color: %faint%;
    font-size: 12px;
}
QListWidget#nav {
    background: transparent;
    border: none;
    outline: none;
}
QListWidget#nav::item {
    padding: 10px 12px;
    margin: 2px 0px;
    border-radius: 8px;
    color: %muted%;
}
QListWidget#nav::item:hover {
    background: %panel%;
    color: %text%;
}
QListWidget#nav::item:selected {
    background: %panel_alt%;
    color: %text%;
}

/* ---- Page text and cards ---- */
QLabel#pageTitle {
    font-size: 20px;
    font-weight: 600;
}
QLabel#pageSub {
    color: %muted%;
}
QLabel#warning {
    color: %warn%;
}
QFrame#card {
    background: %panel%;
    border: 1px solid %line%;
    border-radius: 12px;
}
QLabel#cardTitle {
    font-size: 15px;
    font-weight: 600;
}
QLabel#placeholder {
    color: %muted%;
}

/* ---- Overview numbers ---- */
QLabel#statCaption {
    color: %muted%;
    font-size: 13px;
}
QLabel#statValue {
    font-size: 20px;
    font-weight: 600;
}
QLabel#bigDown {
    color: %inbound%;
    font-size: 40px;
    font-weight: 600;
}
QLabel#bigUp {
    color: %outbound%;
    font-size: 40px;
    font-weight: 600;
}
QLabel#bigUnit {
    color: %muted%;
    font-size: 16px;
    padding-bottom: 6px;
}

/* ---- Interface cards ---- */
QLabel#kindBadge {
    color: %muted%;
    border: 1px solid %line%;
    border-radius: 9px;
    padding: 1px 9px;
    font-size: 12px;
}
QLabel#detailValue {
    font-size: 14px;
    font-weight: 500;
}
QLabel#rateDown {
    color: %inbound%;
    font-size: 22px;
    font-weight: 600;
}
QLabel#rateUp {
    color: %outbound%;
    font-size: 22px;
    font-weight: 600;
}

/* ---- Inputs and buttons ---- */
QLineEdit {
    background: %panel%;
    border: 1px solid %line%;
    border-radius: 8px;
    padding: 8px 12px;
    selection-background-color: %accent%;
}
QLineEdit:focus {
    border-color: %accent%;
}
QPushButton#toggle {
    background: %panel%;
    border: 1px solid %line%;
    border-radius: 8px;
    padding: 8px 14px;
    color: %muted%;
}
QPushButton#toggle:hover {
    border-color: %faint%;
    color: %text%;
}
QPushButton#toggle:checked {
    background: %panel_alt%;
    border-color: %accent%;
    color: %text%;
}

/* ---- Tables ---- */
QTableView {
    background: %panel%;
    alternate-background-color: %row_alt%;
    border: 1px solid %line%;
    border-radius: 12px;
    outline: none;
    selection-background-color: %panel_alt%;
    selection-color: %text%;
}
QTableView::item {
    padding: 4px 10px;
    border: none;
}
QHeaderView::section {
    background: %panel_alt%;
    color: %muted%;
    padding: 9px 10px;
    border: none;
    border-bottom: 1px solid %line%;
    font-weight: 600;
}
QTableView QTableCornerButton::section {
    background: %panel_alt%;
    border: none;
}

/* ---- Scrolling lists ---- */
QScrollArea {
    background: transparent;
    border: none;
}

/* ---- Scroll bars ---- */
QScrollBar:vertical {
    background: transparent;
    width: 12px;
    margin: 0px;
}
QScrollBar::handle:vertical {
    background: %line%;
    border-radius: 5px;
    min-height: 30px;
    margin: 2px;
}
QScrollBar::handle:vertical:hover {
    background: %faint%;
}
QScrollBar:horizontal {
    background: transparent;
    height: 12px;
    margin: 0px;
}
QScrollBar::handle:horizontal {
    background: %line%;
    border-radius: 5px;
    min-width: 30px;
    margin: 2px;
}
QScrollBar::handle:horizontal:hover {
    background: %faint%;
}
QScrollBar::add-line, QScrollBar::sub-line {
    width: 0px;
    height: 0px;
}
QScrollBar::add-page, QScrollBar::sub-page {
    background: transparent;
}
"""


def build_stylesheet() -> str:
    """Return the stylesheet with every %name% replaced by its palette colour (and %font% by the theme's font)."""
    css = _STYLESHEET.replace("%font%", FONTS.get(CURRENT_THEME, _NORMAL_FONT))
    for name, value in PALETTE.items():
        css = css.replace("%" + name + "%", value)
    return css