"""Groups connections by the computer on the other end. No Qt code in here."""

import ipaddress
import queue
import socket
import threading


class HostResolver:
    """Looks up host names (reverse DNS) on background threads, so the window never freezes
    while it waits for a slow answer."""

    def __init__(self, workers=4):
        self._names = {}  # address -> name ("" means no name was found)
        self._queued = set()
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        for _ in range(workers):
            threading.Thread(target=self._work, name="host-lookup", daemon=True).start()

    def lookup(self, address):
        """Return (name, finished). The first call for an address starts the lookup in the background."""
        with self._lock:
            if address in self._names:
                return self._names[address], True
            if address not in self._queued:
                self._queued.add(address)
                self._queue.put(address)
        return "", False

    def _work(self):
        while True:
            address = self._queue.get()
            try:
                name = socket.gethostbyaddr(address)[0]
            except (OSError, UnicodeError):
                name = ""
            with self._lock:
                self._names[address] = name


def _ip_sort_key(address):
    """Text that sorts IP addresses in true numeric order (4 before 6, then by value)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "9-" + address
    return "%d-%039d" % (ip.version, int(ip))


def _join(items, limit=3):
    """'a, b, c' or 'a, b, c +2 more'."""
    items = list(items)
    text = ", ".join(str(item) for item in items[:limit])
    if len(items) > limit:
        text += " +%d more" % (len(items) - limit)
    return text or "-"


def group_hosts(connection_rows, resolver=None):
    """Turn the rows from collect_connections() into one row per remote host.

    Listening ports are skipped, because nothing is on the other end of them.
    Pass a HostResolver to show host names, or None to skip name lookups."""
    groups = {}
    for row in connection_rows:
        address = row["key"][3].split("%")[0]
        if not address or row["listening"]:
            continue
        group = groups.setdefault(address, {
            "connections": 0, "connected": 0, "programs": set(), "services": set(), "ports": set(),
            "network": row["cells"][7],
        })
        group["connections"] += 1
        if row["status"] == "Connected":
            group["connected"] += 1
        program, service, port = row["cells"][0], row["cells"][5], row["key"][4]
        if program != "-":
            group["programs"].add(program)
        if service != "-":
            group["services"].add(service)
        if port:
            group["ports"].add(port)

    hosts = []
    for address, group in groups.items():
        name, finished = "", True
        if resolver is not None and group["network"] != "This computer":
            name, finished = resolver.lookup(address)
        shown_name = name or ("Looking up..." if not finished else "-")

        programs = sorted(group["programs"], key=str.lower)
        services = sorted(group["services"], key=str.lower)
        ports = sorted(group["ports"])
        cells = [shown_name, address, group["network"], str(group["connections"]),
                 _join(programs), _join(services), _join(ports, limit=4)]

        hosts.append({
            "key": address,
            "network": group["network"],
            "internet": group["network"] == "Internet",
            "cells": cells,
            "sort": [shown_name.lower(), _ip_sort_key(address), group["network"], group["connections"],
                     cells[4].lower(), cells[5].lower(), ports[0] if ports else 0],
            # Search looks through the full lists, not the shortened "+2 more" text shown in the table.
            "search": " ".join(
                [shown_name, address, group["network"], " ".join(programs), " ".join(services),
                 " ".join(str(port) for port in ports)]
            ).lower(),
        })
    return hosts