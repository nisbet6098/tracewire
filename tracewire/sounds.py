"""Sound effects: makes the sounds and keeps your sound choices. No Qt code in here.

Tracewire makes its own sounds from simple tones, so nothing is downloaded and there are no sound files to
manage. They are written once to a folder inside Tracewire's data folder and played from there."""

import io
import math
import os
import wave
from pathlib import Path

from .settings import Settings, data_folder

SAMPLE_RATE = 44100
SOUND_VERSION = 1   # change this to make Tracewire write the sound files again

# category name -> what it is called on the Settings page
CATEGORIES = {
    "interface": "Interface sounds (clicks and switches)",
    "events": "Event sounds (finished scans, start-up)",
    "alerts": "Alert sounds",
}

# sound name -> (category, what it is called)
SOUNDS = {
    "click": ("interface", "Click"),
    "switch_on": ("interface", "Switch on"),
    "switch_off": ("interface", "Switch off"),
    "scan_done": ("events", "Scan finished"),
    "startup": ("events", "Start-up"),
    "new_device": ("events", "New device"),
    "alert_medium": ("alerts", "Medium alert"),
    "alert_high": ("alerts", "High alert"),
}

DEFAULT_VOLUME = 70


# ---------------------------------------------------------------------------------------------
# Making the sounds

def _tone(freq, seconds, amplitude=0.45, decay=5.0, harmonics=((1, 1.0),), attack=0.004):
    """One note that starts quickly and fades away. `harmonics` adds overtones for a richer sound."""
    count = int(SAMPLE_RATE * seconds)
    total = sum(weight for _, weight in harmonics)
    samples = []
    for index in range(count):
        t = index / SAMPLE_RATE
        envelope = min(1.0, t / attack) * math.exp(-decay * t / seconds)
        fade_out = min(1.0, (seconds - t) / 0.01)   # a short fade so the end never clicks
        wave_value = sum(weight * math.sin(2 * math.pi * freq * multiple * t)
                         for multiple, weight in harmonics) / total
        samples.append(amplitude * envelope * fade_out * wave_value)
    return samples


def _silence(seconds):
    return [0.0] * int(SAMPLE_RATE * seconds)


def _overlay(first, second):
    """Two sounds played at the same time."""
    length = max(len(first), len(second))
    first = first + [0.0] * (length - len(first))
    second = second + [0.0] * (length - len(second))
    return [a + b for a, b in zip(first, second)]


# How loud each sound's loudest moment is (1.0 is the most a speaker can play). Clicks are the quietest.
PEAKS = {"click": 0.45, "switch_on": 0.7, "switch_off": 0.7, "new_device": 0.75}
DEFAULT_PEAK = 0.85


def synthesise(name):
    """The samples (numbers between -1 and 1) for one named sound, scaled to a sensible loudness."""
    samples = _build(name)
    loudest = max(abs(value) for value in samples) or 1.0
    scale = PEAKS.get(name, DEFAULT_PEAK) / loudest
    return [value * scale for value in samples]


def _build(name):
    if name == "click":
        return _tone(1900, 0.03, 0.30, decay=7, attack=0.001)
    if name == "switch_on":
        return _tone(523, 0.09, 0.45) + _tone(784, 0.16, 0.45)
    if name == "switch_off":
        return _tone(784, 0.09, 0.45) + _tone(523, 0.16, 0.45)
    if name == "scan_done":
        return _overlay(_tone(880, 0.55, 0.40, 5, ((1, 1.0), (2, 0.3))), _tone(1320, 0.45, 0.20, 6))
    if name == "startup":
        return (_tone(440, 0.13, 0.40) + _tone(554, 0.13, 0.40) + _tone(659, 0.13, 0.40)
                + _tone(880, 0.55, 0.42, 4, ((1, 1.0), (2, 0.25))))
    if name == "new_device":
        return _tone(988, 0.09, 0.40) + _silence(0.05) + _tone(1319, 0.15, 0.40)
    if name == "alert_medium":
        beep = _tone(740, 0.14, 0.50, 3, ((1, 1.0), (2, 0.25)))
        return beep + _silence(0.08) + beep
    if name == "alert_high":
        pair = _tone(880, 0.12, 0.55, 2.5, ((1, 1.0), (3, 0.35))) + _tone(660, 0.12, 0.55, 2.5, ((1, 1.0), (3, 0.35)))
        return pair + _silence(0.04) + pair + _silence(0.04) + pair
    raise KeyError(name)


def wav_bytes(samples):
    """The samples as the contents of a 16-bit mono WAV file."""
    data = bytearray()
    for value in samples:
        number = int(max(-1.0, min(1.0, value)) * 32767)
        data += number.to_bytes(2, "little", signed=True)
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(SAMPLE_RATE)
        handle.writeframes(bytes(data))
    return buffer.getvalue()


def sound_folder():
    return data_folder() / "sounds"


def ensure_files(folder=None):
    """Writes any sound file that is missing. Returns {sound name: path}. Raises OSError if the folder
    cannot be written to."""
    folder = Path(folder or sound_folder())
    folder.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name in SOUNDS:
        path = folder / ("%s_v%d.wav" % (name, SOUND_VERSION))
        if not path.exists():
            temporary = path.with_suffix(".tmp")
            temporary.write_bytes(wav_bytes(synthesise(name)))
            os.replace(temporary, path)
        paths[name] = path
    return paths


# ---------------------------------------------------------------------------------------------
# Your choices

class SoundSettings:
    """Whether sound is on, how loud, and which kinds of sound you want. Saved with your other settings."""

    def __init__(self, settings=None):
        self.settings = settings or Settings()
        self.error = ""
        self._pending_volume = None   # a volume you are still dragging the slider to

    @property
    def enabled(self):
        return bool(self.settings.get("sound_enabled", True))

    @property
    def volume(self):
        if self._pending_volume is not None:
            return self._pending_volume
        try:
            value = int(self.settings.get("sound_volume", DEFAULT_VOLUME))
        except (TypeError, ValueError):
            value = DEFAULT_VOLUME
        return max(0, min(100, value))

    def category_on(self, category):
        return bool(self.settings.get("sound_" + category, True))

    def allows(self, category):
        return self.enabled and self.category_on(category)

    def gain(self):
        """The volume as a number from 0 to 1. Curved, because ears hear loudness on a curve."""
        return (self.volume / 100.0) ** 1.5

    def _save(self, key, value):
        saved = self.settings.set(key, value)
        self.error = "" if saved else "Your sound choice could not be saved: %s" % self.settings.error
        return saved

    def set_enabled(self, enabled):
        return self._save("sound_enabled", bool(enabled))

    def set_category(self, category, enabled):
        return self._save("sound_" + category, bool(enabled))

    def set_volume(self, value, save=True):
        """save=False while the slider is being dragged, so the file is written only once, when you let go."""
        value = max(0, min(100, int(value)))
        if not save:
            self._pending_volume = value
            return True
        self._pending_volume = None
        return self._save("sound_volume", value)


# ---------------------------------------------------------------------------------------------
# When to make a sound for an alert

def alert_sound(previous, alerts):
    """Decides whether alerts that have appeared since last time deserve a sound.

    previous: the set of keys of High and Medium alerts that were active last time, or None the first
    time (existing alerts are then taken as already known, so opening the app is not noisy).
    alerts: the alert dicts from the alert engine.
    Returns (sound name or None, the set of active keys to pass in next time)."""
    active = {alert["key"]: alert for alert in alerts
              if alert["active"] and alert["severity"] in ("High", "Medium")}
    keys = set(active)
    if previous is None:
        return None, keys
    fresh = [active[key] for key in keys - previous]
    if not fresh:
        return None, keys
    loud = any(alert["severity"] == "High" for alert in fresh)
    return ("alert_high" if loud else "alert_medium"), keys
