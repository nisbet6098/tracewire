"""Your own rules for alerts: what to hide, what to trust, and how sensitive to be. No Qt code in here.

The rules are saved in settings.json, so they survive closing the app."""

SEVERITY_LEVELS = ("Low", "Medium", "High")   # the lowest severity that is still shown
BURST_CHOICES = (30, 60, 100, 200, 500)
DEFAULT_BURST = 60
MAX_IGNORED = 500
MAX_TRUSTED = 200

_LEVEL = {name: number for number, name in enumerate(SEVERITY_LEVELS)}

KEY_MIN = "alert_min_severity"
KEY_BURST = "alert_burst_hosts"
KEY_TRUSTED = "alert_trusted"
KEY_IGNORED = "alert_ignored"


def signature(key):
    """What "ignore this alert" matches on. An alert about a connection into one of your services is ignored for
    that service as a whole, not just for the one outside address that happened to connect."""
    key = tuple(key)
    if key and key[0] == "incoming":
        return key[:3]
    return key


def _whole_number(value, default, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return min(high, max(low, value))


def _clean_signature(parts):
    if not isinstance(parts, list) or not parts:
        return None
    if not all(isinstance(part, (str, int)) and not isinstance(part, bool) for part in parts):
        return None
    return tuple(parts)


class AlertRules:
    def __init__(self, settings):
        self.settings = settings
        self.error = ""

        level = settings.get(KEY_MIN, "Low")
        self.min_severity = level if level in _LEVEL else "Low"
        self.burst_hosts = _whole_number(settings.get(KEY_BURST), DEFAULT_BURST, 2, 10000)

        self.trusted = []
        saved = settings.get(KEY_TRUSTED, [])
        for name in saved if isinstance(saved, list) else []:
            if isinstance(name, str) and name.strip() and name.strip().lower() not in [t.lower() for t in self.trusted]:
                self.trusted.append(name.strip())

        self.ignored = []   # [{"sig": tuple, "label": str}]
        saved = settings.get(KEY_IGNORED, [])
        for item in saved if isinstance(saved, list) else []:
            sig = _clean_signature(item.get("sig")) if isinstance(item, dict) else None
            if sig and sig not in [entry["sig"] for entry in self.ignored]:
                self.ignored.append({"sig": sig, "label": str(item.get("label", "")) or "Ignored alert"})
        self._rebuild()

    def _rebuild(self):
        self._trusted_lower = {name.lower() for name in self.trusted}
        self._ignored_sigs = {entry["sig"] for entry in self.ignored}

    def _save(self, key, value):
        saved = self.settings.set(key, value)
        self.error = "" if saved else "The change could not be saved, so it will reset next time: %s" % self.settings.error
        return saved

    def _save_ignored(self):
        return self._save(KEY_IGNORED, [{"sig": list(entry["sig"]), "label": entry["label"]} for entry in self.ignored])

    # ---- the question the alert engine asks ----

    def hides(self, alert):
        """True if this alert should not be shown, because of your rules."""
        program = alert.get("program", "").lower()
        if program and program in self._trusted_lower:
            return True
        if signature(alert["key"]) in self._ignored_sigs:
            return True
        return _LEVEL[alert["severity"]] < _LEVEL[self.min_severity]

    # ---- changing the rules (each returns False if it could not be saved) ----

    def set_min_severity(self, level):
        if level not in _LEVEL:
            return False
        self.min_severity = level
        return self._save(KEY_MIN, level)

    def set_burst_hosts(self, count):
        self.burst_hosts = _whole_number(count, DEFAULT_BURST, 2, 10000)
        return self._save(KEY_BURST, self.burst_hosts)

    def can_trust(self, program):
        return bool(program) and program.strip() not in ("", "-")

    def trust(self, program):
        program = (program or "").strip()
        if not self.can_trust(program) or program.lower() in self._trusted_lower or len(self.trusted) >= MAX_TRUSTED:
            return True
        self.trusted.append(program)
        self._rebuild()
        return self._save(KEY_TRUSTED, self.trusted)

    def untrust(self, program):
        self.trusted = [name for name in self.trusted if name.lower() != program.lower()]
        self._rebuild()
        return self._save(KEY_TRUSTED, self.trusted)

    def ignore(self, key, label):
        sig = signature(key)
        if sig in self._ignored_sigs or len(self.ignored) >= MAX_IGNORED:
            return True
        self.ignored.append({"sig": sig, "label": label})
        self._rebuild()
        return self._save_ignored()

    def unignore(self, index):
        if 0 <= index < len(self.ignored):
            del self.ignored[index]
            self._rebuild()
            return self._save_ignored()
        return True