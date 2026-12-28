"""Tracewire's saved settings: a small JSON file in your user data folder. No Qt code in here."""

import json
import os
from pathlib import Path

from .speedtest import history_path


def data_folder():
    """The folder where Tracewire keeps its saved files (speed test history, usage, settings)."""
    return history_path().parent


class Settings:
    def __init__(self, path=None):
        self.path = Path(path or data_folder() / "settings.json")
        self.error = ""
        self._data = self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def get(self, key, default=None):
        return self._data.get(key, default)

    def set(self, key, value):
        """Change a setting and save it. Returns False if it could not be saved (it still applies until you quit)."""
        self._data = {**self._load(), key: value}  # re-read first, so another Settings object's changes are kept
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, indent=1)
            os.replace(temporary, self.path)  # replace in one step, so a crash never leaves half a file
        except OSError as error:
            self.error = str(error)
            return False
        self.error = ""
        return True