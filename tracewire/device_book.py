"""Remembers every device Tracewire has seen on each network, and which ones you have marked as known.
No Qt code in here.

The first scan on a network is treated as the starting point: every device found then counts as known.
A device that turns up on a later scan is "new" until you mark it as known. Devices are remembered per
network, so taking the laptop to a cafe does not turn every device there into a new-device alert."""

import json
import os
from datetime import datetime
from pathlib import Path

from .settings import data_folder

MAX_DEVICES = 500                    # per network
TIME_FORMAT = "%Y-%m-%dT%H:%M:%S"
_FIELDS = ("ip", "mac", "name", "vendor", "kind", "private_mac")


def to_text(moment):
    return moment.strftime(TIME_FORMAT)


def from_text(text):
    try:
        return datetime.strptime(text, TIME_FORMAT)
    except (TypeError, ValueError):
        return datetime.now()


class DeviceBook:
    def __init__(self, path=None):
        self.path = Path(path or data_folder() / "devices.json")
        self.error = ""
        self.networks = {}       # network id -> {device key: entry}
        self.last_network = ""   # the network you were on last time
        self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        networks = data.get("networks", {})
        if isinstance(networks, dict):
            for network_id, entries in networks.items():
                if isinstance(entries, dict):
                    self.networks[network_id] = {key: entry for key, entry in entries.items()
                                                 if isinstance(entry, dict)}
        last = data.get("last_network", "")
        self.last_network = last if isinstance(last, str) else ""

    def _save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump({"networks": self.networks, "last_network": self.last_network}, handle, indent=1)
            os.replace(temporary, self.path)  # replace in one step, so a crash never leaves half a file
        except OSError as problem:
            self.error = "Your list of known devices could not be saved: %s" % problem
            return False
        self.error = ""
        return True

    def record(self, found, now, network_id):
        """Notes the devices a scan found. Returns the ones that are new, as dicts from `found`."""
        first_time = network_id not in self.networks
        known = self.networks.setdefault(network_id, {})
        fresh = []
        for device in found:
            key = device["key"]
            entry = known.get(key)
            if entry is None:
                # Your own computer, your router and devices with no MAC address are never "new".
                approved = (first_time or device.get("is_this") or device.get("is_gateway")
                            or not device.get("mac"))
                entry = known[key] = {"first_seen": to_text(now), "approved": bool(approved)}
                if not approved:
                    fresh.append(device)
            for field in _FIELDS:
                value = device.get(field)
                if value not in (None, "") or field not in entry:
                    entry[field] = value if value is not None else ""
            entry["last_seen"] = to_text(now)
        self.last_network = network_id
        self._prune(known)
        self._save()
        return fresh

    @staticmethod
    def _prune(known):
        """Keeps the list from growing for ever: the devices not seen for longest are forgotten first."""
        extra = len(known) - MAX_DEVICES
        if extra > 0:
            oldest = sorted(known, key=lambda key: known[key].get("last_seen", ""))
            for key in oldest[:extra]:
                del known[key]

    def entry(self, key):
        return self.networks.get(self.last_network, {}).get(key)

    def approve(self, key):
        entry = self.entry(key)
        if entry is None:
            return False
        entry["approved"] = True
        return self._save()

    def approve_all(self):
        for entry in self.networks.get(self.last_network, {}).values():
            entry["approved"] = True
        return self._save()

    def offline_devices(self, network_id):
        """Devices remembered for a network, as dicts like the ones a scan produces, all marked offline.
        Used to fill the table straight away when Tracewire starts."""
        devices = {}
        for key, entry in self.networks.get(network_id, {}).items():
            devices[key] = {
                "key": key,
                "ip": entry.get("ip", ""),
                "mac": entry.get("mac", ""),
                "name": entry.get("name", ""),
                "vendor": entry.get("vendor", ""),
                "kind": entry.get("kind") or "device",
                "private_mac": bool(entry.get("private_mac")),
                "is_gateway": False,
                "is_this": False,
                "online": False,
                "approved": bool(entry.get("approved")),
                "first_seen": from_text(entry.get("first_seen")),
                "last_seen": from_text(entry.get("last_seen")),
            }
        return devices
