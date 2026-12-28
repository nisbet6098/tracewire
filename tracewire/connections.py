"""Reads the list of network connections from the operating system. No Qt code in here."""

import ipaddress
import socket

import psutil

from .services import service_name

# Raw operating-system status -> plain-language status
_FRIENDLY_STATUS = {
    "ESTABLISHED": "Connected",
    "LISTEN": "Listening",
    "SYN_SENT": "Connecting",
    "SYN_RECV": "Connecting",
    "FIN_WAIT1": "Closing",
    "FIN_WAIT2": "Closing",
    "TIME_WAIT": "Closing",
    "CLOSE_WAIT": "Closing",
    "LAST_ACK": "Closing",
    "CLOSING": "Closing",
    "CLOSE": "Closing",
    "NONE": "Open",
}

_program_cache = {}


def _program_name(pid):
    """Name of the program that owns a connection. Remembered so we only ask Windows once per program."""
    if not pid:
        return "-"
    name = _program_cache.get(pid)
    if name is None:
        try:
            name = psutil.Process(pid).name()
        except psutil.NoSuchProcess:
            return "(ended)"
        except psutil.AccessDenied:
            name = "System process"
        except psutil.Error:
            return "(unknown)"
        _program_cache[pid] = name
    return name


def classify_address(address):
    """Where a remote address lives: this computer, the local network, or the internet."""
    if not address:
        return "-"
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return "Unknown"
    if ip.is_loopback:
        return "This computer"
    if ip.is_global:
        return "Internet"
    return "Local network"


def format_endpoint(address, port):
    """Join an address and port for display, e.g. 192.168.1.5:443 or [::1]:443."""
    if not address:
        return "-"
    address = address.split("%")[0]
    if not port:
        return address
    if ":" in address:
        return "[%s]:%d" % (address, port)
    return "%s:%d" % (address, port)


def collect_connections():
    """Return one dict per connection or listening port.

    Raises PermissionError with a readable message if the operating system refuses access.
    """
    try:
        raw = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        raise PermissionError(
            "The operating system blocked access to the connection list. "
            "Close Tracewire and start it again as administrator."
        )

    rows = []
    for conn in raw:
        protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        local_address, local_port = (conn.laddr.ip, conn.laddr.port) if conn.laddr else ("", 0)
        remote_address, remote_port = (conn.raddr.ip, conn.raddr.port) if conn.raddr else ("", 0)
        pid = conn.pid or 0

        program = _program_name(pid)
        status = _FRIENDLY_STATUS.get(conn.status, conn.status.title() if conn.status else "Open")
        service = service_name(protocol, remote_port or local_port)
        network = classify_address(remote_address)
        local = format_endpoint(local_address, local_port)
        remote = format_endpoint(remote_address, remote_port)

        rows.append({
            "key": (protocol, local_address, local_port, remote_address, remote_port, pid),
            "status": status,
            "listening": conn.status == "LISTEN",
            "internet": network == "Internet",
            # What the table shows, in column order
            "cells": [program, str(pid) if pid else "-", protocol, local, remote, service or "-", status, network],
            # What the table sorts by, in column order
            "sort": [program.lower(), pid, protocol, local, remote, service.lower(), status, network],
            # Lower-case text the search box looks through
            "search": " ".join([program, str(pid), protocol, local, remote, service, status, network]).lower(),
        })

    # Forget programs that no longer own any connection, so reused process IDs never show a stale name.
    active = {row["key"][5] for row in rows}
    for pid in [p for p in _program_cache if p not in active]:
        del _program_cache[pid]

    return rows