"""Decides when Tracewire shows a pop-up notification, and what it says. No Qt code in here.

Pop-ups are for things worth knowing straight away: a new Medium or High alert, or a new device on your network.
They never act on anything; clicking one only opens Tracewire on that exact alert or device so you can decide.

Rules that keep them from nagging:
- Nothing pops up for alerts that were already there when Tracewire started.
- Several new alerts found in the same check share one pop-up.
- The same alert does not pop up again within REPEAT_MINUTES, even if it clears and comes back.
- Alerts you trust or ignore never reach this point (the alert engine removes them first).
"""

import time

from .settings import Settings

REPEAT_MINUTES = 10
MAX_NAMES = 3          # names listed in one pop-up before "and N more"
MAX_TEXT = 240         # Windows cuts long notification text, so keep it short

# Which alerts pop up: (saved value, button text)
ALERT_LEVEL_CHOICES = (
    ("Medium", "Medium and High (default)"),
    ("High", "High only"),
    ("Off", "Off"),
)
DEFAULT_ALERT_LEVEL = "Medium"

_RANK = {"High": 0, "Medium": 1, "Low": 2}

KEY_CLOSE_TO_TRAY = "close_to_tray"
KEY_ALERT_LEVEL = "notify_alerts"
KEY_DEVICES = "notify_devices"

# Where a click on the pop-up takes you
TARGET_ALERTS = "alerts"
TARGET_DEVICES = "devices"


class NotifyPrefs:
    """Your choices from the "Tray and notifications" card. Each setter returns False if it could not be saved."""

    def __init__(self, settings=None):
        self.settings = settings or Settings()
        self.error = ""
        self.close_to_tray = self.settings.get(KEY_CLOSE_TO_TRAY, True) is not False
        level = self.settings.get(KEY_ALERT_LEVEL, DEFAULT_ALERT_LEVEL)
        self.alert_level = level if level in dict(ALERT_LEVEL_CHOICES) else DEFAULT_ALERT_LEVEL
        self.devices = self.settings.get(KEY_DEVICES, True) is not False

    def _save(self, key, value):
        saved = self.settings.set(key, value)
        self.error = "" if saved else self.settings.error
        return saved

    def set_close_to_tray(self, on):
        self.close_to_tray = bool(on)
        return self._save(KEY_CLOSE_TO_TRAY, self.close_to_tray)

    def set_alert_level(self, level):
        if level not in dict(ALERT_LEVEL_CHOICES):
            return False
        self.alert_level = level
        return self._save(KEY_ALERT_LEVEL, level)

    def set_devices(self, on):
        self.devices = bool(on)
        return self._save(KEY_DEVICES, self.devices)


def _shorten(text, limit=MAX_TEXT):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _names(names):
    """'A, B and C' or 'A, B, C and 4 more'."""
    names = [str(name) for name in names if str(name).strip()]
    if len(names) <= 1:
        return names[0] if names else ""
    if len(names) <= MAX_NAMES:
        return ", ".join(names[:-1]) + " and " + names[-1]
    return ", ".join(names[:MAX_NAMES]) + " and %d more" % (len(names) - MAX_NAMES)


class AlertNotifier:
    """Remembers which alerts it has seen, and says when a pop-up is due."""

    def __init__(self, repeat_minutes=REPEAT_MINUTES):
        self.repeat_seconds = repeat_minutes * 60
        self._previous = None   # keys of alerts active at the last check; None until the first check
        self._last_shown = {}   # alert key -> when it last popped up

    def check(self, alerts, level, now=None):
        """alerts: the alert dicts from the alert engine. level: "High", "Medium" or "Off".
        Returns a pop-up dict {"title", "text", "warning", "target", "key"} or None."""
        now = time.monotonic() if now is None else now
        active = {alert["key"]: alert for alert in alerts if alert.get("active")}
        keys = set(active)
        previous, self._previous = self._previous, keys
        if previous is None or level not in _RANK:   # first check, or pop-ups for alerts are off
            return None

        fresh = []
        for key in keys - previous:
            alert = active[key]
            if _RANK.get(alert.get("severity"), 9) > _RANK[level]:
                continue
            if now - self._last_shown.get(key, -1e18) < self.repeat_seconds:
                continue
            fresh.append(alert)
        if not fresh:
            return None
        for alert in fresh:
            self._last_shown[alert["key"]] = now
        # forget old entries so this never grows without end
        self._last_shown = {k: t for k, t in self._last_shown.items() if now - t < self.repeat_seconds}
        return alert_popup(fresh)


def alert_popup(fresh):
    """The pop-up for one or more new alerts, most serious first. Its "key" is the most serious alert's key,
    so a click can select that alert."""
    fresh = sorted(fresh, key=lambda alert: (_RANK.get(alert.get("severity"), 9), alert.get("title", "")))
    high = sum(1 for alert in fresh if alert.get("severity") == "High")
    if len(fresh) == 1:
        alert = fresh[0]
        title = "%s alert: %s" % (alert.get("severity", ""), alert.get("title", ""))
        program = alert.get("program", "")
        detail = alert.get("detail", "")
        # Most details already start with the program ("python.exe started ..."), so only add it when they do not.
        if program and not detail.lower().startswith(program.lower()):
            text = "%s - %s" % (program, detail)
        else:
            text = detail
    else:
        title = "%d new alerts" % len(fresh) + (" (%d High)" % high if high else "")
        text = _names([alert.get("title", "") for alert in fresh]) + "."
    text = _shorten(text)
    if text and text[-1] not in ".!?":
        text += "."
    text += " Click to open Alerts."
    return {"title": _shorten(title, 64), "text": text, "warning": high > 0, "target": TARGET_ALERTS,
            "key": fresh[0].get("key")}


def device_popup(names, keys=None):
    """The pop-up for devices that have just joined your network, or None if the list is empty.
    keys: the devices' keys in the same order, so a click can highlight the first one on the Network Map."""
    names = [str(name).strip() or "An unknown device" for name in (names or [])]
    if not names:
        return None
    if len(names) == 1:
        title = "New device on your network"
        text = "%s joined." % _names(names)
    else:
        title = "%d new devices on your network" % len(names)
        text = "%s joined." % _names(names)
    text = _shorten(text) + " Click to open Network Map and approve or check it."
    return {"title": title, "text": text, "warning": False, "target": TARGET_DEVICES,
            "key": keys[0] if keys else None}


def test_popup():
    """What the "Show a test notification" button shows."""
    return {"title": "Tracewire test notification",
            "text": "Notifications are working. Click this to open Tracewire.",
            "warning": False, "target": "", "key": None}
