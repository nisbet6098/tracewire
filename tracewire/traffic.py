"""Turns the captured byte counts into the Traffic page's tables and charts. No Qt code in here."""

from collections import Counter

from .formatting import format_bytes
from .hosts import _ip_sort_key, _join
from .services import COMMON_PORTS, service_name

TOP_SERVICES = 5
TOP_PROGRAMS = 6
MAX_HOST_ROWS = 500

_NO_PROGRAM = ("-", "(ended)", "(unknown)")


def make_lookup(connection_rows):
    """Build the function that finds which program owns a conversation, from the current connection list."""
    exact = {}
    by_port = {}
    for row in connection_rows:
        program = row["cells"][0]
        if program in _NO_PROGRAM:
            continue
        protocol, _local_address, local_port, remote_address, remote_port, _pid = row["key"]
        if remote_address and not row["listening"]:
            exact[(protocol, local_port, remote_address.split("%")[0], remote_port)] = program
        by_port.setdefault((protocol, local_port), program)

    def lookup(key):
        return exact.get(key) or by_port.get((key[0], key[1]))

    return lookup


def service_of(protocol, local_port, remote_port):
    """A plain-language name for what a conversation is, or "Other"."""
    if protocol == "ICMP":
        return "ICMP"
    port = remote_port if (remote_port in COMMON_PORTS or local_port not in COMMON_PORTS) else local_port
    return service_name(protocol, port) or "Other"


def top_with_other(counter, count):
    """The biggest few entries, then everything else added together as "Other"."""
    named = [(label, amount) for label, amount in counter.most_common() if label != "Other"]
    top = named[:count]
    rest = sum(amount for _label, amount in named[count:]) + counter.get("Other", 0)
    if rest:
        top.append(("Other", rest))
    return top


def build_traffic(flows, totals):
    """flows and totals come from FlowStats.snapshot()."""
    hosts = {}
    programs = Counter()
    services = Counter()
    for (protocol, local_port, remote, remote_port), down, up, packets, program in flows:
        service = service_of(protocol, local_port, remote_port)
        programs[program or "Unknown"] += down + up
        services[service] += down + up
        host = hosts.setdefault(remote, {"down": 0, "up": 0, "packets": 0, "programs": set(), "services": set()})
        host["down"] += down
        host["up"] += up
        host["packets"] += packets
        if program:
            host["programs"].add(program)
        if service != "Other":
            host["services"].add(service)

    rows = []
    for address, host in hosts.items():
        total = host["down"] + host["up"]
        names = sorted(host["programs"], key=str.lower)
        kinds = sorted(host["services"], key=str.lower)
        cells = [address, _join(names), _join(kinds), format_bytes(host["down"]), format_bytes(host["up"]),
                 format_bytes(total), str(host["packets"])]
        rows.append({
            "key": address,
            "cells": cells,
            "sort": [_ip_sort_key(address), cells[1].lower(), cells[2].lower(), host["down"], host["up"], total,
                     host["packets"]],
            "search": " ".join([address] + names + kinds).lower(),
            "total": total,
        })
    rows.sort(key=lambda row: row["total"], reverse=True)
    return {
        "rows": rows[:MAX_HOST_ROWS],
        "programs": programs.most_common(TOP_PROGRAMS),
        "services": top_with_other(services, TOP_SERVICES),
        "hosts": len(hosts),
        "totals": totals,
    }