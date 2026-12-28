"""Plays Tracewire's sound effects, using your choices from the Settings page."""

import sys
import time

from PySide6.QtCore import QObject, QUrl

try:
    from PySide6.QtMultimedia import QSoundEffect
except ImportError:  # the sound part of Qt is missing: Tracewire still works, just silently
    QSoundEffect = None

try:
    import winsound  # Windows only. Used if Qt's own sound player is not available (no volume control).
except ImportError:
    winsound = None

from .sounds import SOUNDS, SoundSettings, ensure_files

# Seconds that must pass before the same sound can play again, so nothing ever stutters or nags
_COOLDOWN = {"click": 0.05, "alert_medium": 4.0, "alert_high": 4.0}
_DEFAULT_COOLDOWN = 0.25


class SoundManager(QObject):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.prefs = SoundSettings()
        self.error = ""
        self.paths = {}
        self._effects = {}
        self._last = {}

        try:
            self.paths = ensure_files()
        except OSError as problem:
            self.error = "Sound effects are off because the sound files could not be written: %s" % problem
            return

        if QSoundEffect is not None:
            for name, path in self.paths.items():
                effect = QSoundEffect(self)
                effect.setSource(QUrl.fromLocalFile(str(path)))  # loaded now, so the first play is instant
                self._effects[name] = effect
        elif winsound is None:
            self.error = "Sound effects are not available because this copy of Qt has no sound support."
        else:
            self.error = "Qt's sound player is missing, so the volume slider has no effect."

    @property
    def available(self):
        return bool(self.paths) and (bool(self._effects) or winsound is not None)

    def play(self, name, test=False):
        """Plays a sound if your settings allow it. test=True is for the buttons on the Settings page:
        it ignores the per-kind switches but still respects the main switch and the volume."""
        if name not in SOUNDS or not self.available:
            return
        category = SOUNDS[name][0]
        if not self.prefs.enabled or not (test or self.prefs.category_on(category)):
            return
        if self.prefs.volume <= 0:
            return

        now = time.monotonic()
        if not test and now - self._last.get(name, 0.0) < _COOLDOWN.get(name, _DEFAULT_COOLDOWN):
            return
        self._last[name] = now

        effect = self._effects.get(name)
        if effect is not None:
            effect.setVolume(self.prefs.gain())
            effect.play()
        elif winsound is not None:
            try:
                winsound.PlaySound(str(self.paths[name]), winsound.SND_FILENAME | winsound.SND_ASYNC)
            except RuntimeError:
                pass
