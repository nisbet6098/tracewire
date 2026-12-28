"""Counts connections by service, transport and port. No Qt code in here.

Only live connections are counted: connections that are closing are ignored, because they
are already finished and would only add noise."""

from collections import Counter

from .hosts import _join
from .services import COMMON_PORTS, service_name

TOP_SERVICES = 5  # the donut shows this many services, then everything else as "Other"


def _classify(row):
    """Work out which port identifies this connection, and which way it goes.

    Returns (type, port) where type is "Outgoing" (this computer connected to a remote service),
    "Incoming" (a remote computer connected to a service on this computer) or "Listening"
    (waiting for connections)."""
    _protocol, _local_address, local_port, remote_address, remote_port, _pid = row["key"]
    if row["listening"] or not remote_address:
        return "Listening", local_port
    if remote_port in COMMON_PORTS or local_port not in COMMON_PORTS:
        return "Outgoing", remote_port
    return "Incoming", local_port


def _is_live(row):
    """A connection that exists right now: it has a remote end, it is not just listening, and it is not closing."""
    return bool(row["key"][3]) and not row["listening"] and row["status"] != "Closing"


def port_rows(connection_rows):
    """One row per (type, transport, port) for the ports table."""
    groups = {}
    for row in connection_rows:
        kind, port = _classify(row)
        if kind != "Listening" and not _is_live(row):
            continue
        protocol = row["key"][0]
        group = groups.setdefault((kind, protocol, port), {"connections": 0, "hosts": set(), "programs": set()})
        group["connections"] += 1
        remote_address = row["key"][3].split("%")[0]
        if remote_address:
            group["hosts"].add(remote_address)
        program = row["cells"][0]
        if program != "-":
            group["programs"].add(program)

    result = []
    for (kind, protocol, port), group in groups.items():
        service = service_name(protocol, port)
        programs = sorted(group["programs"], key=str.lower)
        hosts = len(group["hosts"])
        cells = [str(port), protocol, service or "-", kind, str(group["connections"]),
                 str(hosts) if hosts else "-", _join(programs)]
        result.append({
            "key": (kind, protocol, port),
            "kind": kind,
            "cells": cells,
            "sort": [port, protocol, service.lower(), kind, group["connections"], hosts, cells[6].lower()],
            # Search looks through every program, not the shortened "+2 more" text in the table.
            "search": " ".join([str(port), protocol, service, kind] + programs).lower(),
        })
    return result


def summarize(connection_rows):
    """Totals for the charts: connections by service, by transport, and by where they go."""
    live = [row for row in connection_rows if _is_live(row)]

    services = Counter()
    for row in live:
        _kind, port = _classify(row)
        services[service_name(row["key"][0], port) or "Other"] += 1

    other = services.pop("Other", 0)
    ranked = sorted(services.items(), key=lambda item: (-item[1], item[0]))
    top = ranked[:TOP_SERVICES]
    other += sum(count for _, count in ranked[TOP_SERVICES:])
    if other:
        top.append(("Other", other))

    transport = Counter(row["key"][0] for row in live)
    scope = Counter(row["cells"][7] for row in live)
    return {
        "total": len(live),
        "services": top,
        "transport": [("TCP", transport["TCP"]), ("UDP", transport["UDP"])],
        "scope": [(name, scope[name]) for name in ("Internet", "Local network", "This computer")],
    }