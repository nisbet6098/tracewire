"""Per-adapter details and live speeds. No Qt code in here. Works without administrator rights."""

import re
import socket
import time
from collections import deque

import psutil

HISTORY = 60                 # seconds of speed history kept for each adapter's mini chart
STATIC_REFRESH_SECONDS = 5   # addresses and link state change rarely, so they are read less often

# Order the kinds of adapter are listed in
KIND_ORDER = {"Wi-Fi": 0, "Ethernet": 1, "VPN": 2, "Virtual": 3, "Bluetooth": 4, "Other": 5, "Loopback": 6}

_VIRTUAL_WORDS = ("vethernet", "vmware", "virtualbox", "hyper-v", "docker", "virbr", "vmnet", "wsl", "veth")
_VPN_WORDS = ("tailscale", "wireguard", "openvpn", "nordlynx", "zerotier", "proton", "vpn")
_WIFI_WORDS = ("wi-fi", "wifi", "wireless", "wlan")


def classify_interface(name):
    """Guess what kind of adapter this is from its name."""
    lower = name.lower()
    if lower == "lo" or "loopback" in lower:
        return "Loopback"
    if "bluetooth" in lower:
        return "Bluetooth"
    if any(word in lower for word in _VIRTUAL_WORDS) or lower.startswith("br-"):
        return "Virtual"
    if any(word in lower for word in _VPN_WORDS) or re.match(r"^(tun|tap|wg|ppp|utun)\d", lower):
        return "VPN"
    if any(word in lower for word in _WIFI_WORDS) or lower.startswith("wl"):
        return "Wi-Fi"
    if "ethernet" in lower or "local area connection" in lower or re.match(r"^(eth|en)\d", lower):
        return "Ethernet"
    return "Other"


def _read_static():
    """Addresses, link state, speed and MTU for every adapter."""
    stats = psutil.net_if_stats()
    result = {}
    for name, entries in psutil.net_if_addrs().items():
        ipv4, ipv6, mac = [], [], ""
        for entry in entries:
            if entry.family == socket.AF_INET:
                ipv4.append(entry.address)
            elif entry.family == socket.AF_INET6:
                ipv6.append(entry.address.split("%")[0])
            elif entry.family == psutil.AF_LINK:
                mac = entry.address

        stat = stats.get(name)
        kind = classify_interface(name)
        up = bool(stat and stat.isup)
        # 169.254.x.x means "no address was assigned", so it does not count as being in use.
        has_address = any(not address.startswith("169.254.") for address in ipv4)
        result[name] = {
            "name": name,
            "kind": kind,
            "up": up,
            "speed": stat.speed if stat else 0,   # megabits per second, 0 if unknown
            "mtu": stat.mtu if stat else 0,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "mac": mac,
            "active": up and has_address and kind != "Loopback",
        }
    return result


class InterfaceSampler:
    """Call sample() about once a second. Returns one dict per adapter, in display order."""

    def __init__(self):
        self._static = {}
        self._static_time = 0.0
        self._last_time = None
        self._last = {}       # name -> (bytes received, bytes sent) at the previous sample
        self._baseline = {}   # name -> counters when we first saw the adapter (for session totals)
        self._history = {}    # name -> (download deque, upload deque)

    def sample(self):
        now = time.monotonic()
        if not self._static or now - self._static_time >= STATIC_REFRESH_SECONDS:
            self._static = _read_static()
            self._static_time = now

        counters = psutil.net_io_counters(pernic=True)
        elapsed = None if self._last_time is None else max(now - self._last_time, 0.001)

        adapters = []
        for name, static in self._static.items():
            down = up = 0.0
            total_down = total_up = 0
            current = counters.get(name)
            if current is not None:
                baseline = self._baseline.setdefault(name, (current.bytes_recv, current.bytes_sent))
                previous = self._last.get(name)
                if previous is not None and elapsed:
                    down = max(0, current.bytes_recv - previous[0]) / elapsed
                    up = max(0, current.bytes_sent - previous[1]) / elapsed
                self._last[name] = (current.bytes_recv, current.bytes_sent)
                total_down = max(0, current.bytes_recv - baseline[0])
                total_up = max(0, current.bytes_sent - baseline[1])

            history = self._history.setdefault(
                name, (deque([0.0] * HISTORY, maxlen=HISTORY), deque([0.0] * HISTORY, maxlen=HISTORY))
            )
            history[0].append(down)
            history[1].append(up)

            adapter = dict(static)
            adapter.update(
                rate_down=down,
                rate_up=up,
                total_down=total_down,
                total_up=total_up,
                history_down=list(history[0]),
                history_up=list(history[1]),
            )
            adapters.append(adapter)

        self._last_time = now
        adapters.sort(key=lambda a: (not a["active"], KIND_ORDER[a["kind"]], a["name"].lower()))
        return adapters