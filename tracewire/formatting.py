"""Number formatting helpers shared by every page."""

_RATE_UNITS = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"]
_BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"]


def _number(value, whole=False):
    """Format a number with 3 or 4 significant digits and no trailing zeros."""
    if whole or value >= 100 or value == 0:
        return "%d" % round(value)
    text = "%.1f" % value if value >= 10 else "%.2f" % value
    return text.rstrip("0").rstrip(".")


def format_rate(bytes_per_second):
    """Return (number, unit) for a speed, shown in bits per second. Example: ("12.4", "Mbps")."""
    value = float(bytes_per_second) * 8
    unit = 0
    while value >= 1000 and unit < len(_RATE_UNITS) - 1:
        value /= 1000
        unit += 1
    return _number(value), _RATE_UNITS[unit]


def format_bytes(count):
    """Return a data size as text. Example: "1.25 GB"."""
    value = float(count)
    unit = 0
    while value >= 1024 and unit < len(_BYTE_UNITS) - 1:
        value /= 1024
        unit += 1
    return "%s %s" % (_number(value, whole=(unit == 0)), _BYTE_UNITS[unit])