"""Builds the tables the Export page saves, and writes them as CSV or JSON. No Qt code in here.

Every table is a snapshot of right now. Lists such as programs are written in full, joined with "; ",
not shortened to "+2 more" like the on-screen tables."""

import csv
import json
from datetime import datetime
from pathlib import Path

from . import APP_NAME, __version__
from .alerts import SEVERITIES
from .hosts import _ip_sort_key
from .protocols import _classify, _is_live
from .services import service_name

# (key, button text, one-line description)
DATASETS = [
    ("connections", "Connections", "Every connection and listening port right now"),
    ("hosts", "Hosts", "One row per computer you are talking to"),
    ("ports", "Ports", "Connections grouped by port and service"),
    ("alerts", "Alerts", "Everything on the Alerts page, including cleared alerts"),
]

FORMATS = ("csv", "json")


def _text(value):
    """Missing values are written as empty (CSV) or null (JSON)."""
    return None if value in ("", "-") else value


def _joined(items):
    return "; ".join(str(item) for item in items) or None


def _connections(rows):
    columns = ["Program", "PID", "Protocol", "Local address", "Remote address", "Service", "Status", "Network"]
    table = []
    for row in rows:
        cells = row["cells"]
        pid = row["key"][5]
        table.append([_text(cells[0]), pid or None, cells[2], _text(cells[3]), _text(cells[4]),
                      _text(cells[5]), cells[6], cells[7]])
    table.sort(key=lambda r: ((r[0] or "").lower(), r[1] or 0, r[2], r[3] or ""))
    return columns, table


def _hosts(rows, resolver):
    columns = ["Host name", "IP address", "Network", "Connections", "Programs", "Services", "Remote ports"]
    groups = {}
    for row in rows:
        address = row["key"][3].split("%")[0]
        if not address or row["listening"]:
            continue
        group = groups.setdefault(address, {"count": 0, "network": row["cells"][7],
                                            "programs": set(), "services": set(), "ports": set()})
        group["count"] += 1
        if row["cells"][0] != "-":
            group["programs"].add(row["cells"][0])
        if row["cells"][5] != "-":
            group["services"].add(row["cells"][5])
        if row["key"][4]:
            group["ports"].add(row["key"][4])

    table = []
    for address, group in groups.items():
        name = ""
        if resolver is not None and group["network"] != "This computer":
            name, _finished = resolver.lookup(address)
        table.append([name or None, address, group["network"], group["count"],
                      _joined(sorted(group["programs"], key=str.lower)),
                      _joined(sorted(group["services"], key=str.lower)),
                      _joined(sorted(group["ports"]))])
    table.sort(key=lambda r: (-r[3], _ip_sort_key(r[1])))
    return columns, table


def _ports(rows):
    columns = ["Port", "Transport", "Service", "Type", "Connections", "Hosts", "Programs"]
    groups = {}
    for row in rows:
        kind, port = _classify(row)
        if kind != "Listening" and not _is_live(row):
            continue
        protocol = row["key"][0]
        group = groups.setdefault((kind, protocol, port), {"count": 0, "hosts": set(), "programs": set()})
        group["count"] += 1
        address = row["key"][3].split("%")[0]
        if address:
            group["hosts"].add(address)
        if row["cells"][0] != "-":
            group["programs"].add(row["cells"][0])

    table = []
    for (kind, protocol, port), group in groups.items():
        table.append([port, protocol, _text(service_name(protocol, port)), kind, group["count"],
                      len(group["hosts"]), _joined(sorted(group["programs"], key=str.lower))])
    table.sort(key=lambda r: (-r[4], r[0], r[1]))
    return columns, table


def _alerts(alerts):
    columns = ["Severity", "Alert", "Details", "Program", "First seen", "Last seen", "Status", "What to do"]
    table = []
    for alert in alerts:
        table.append([alert["severity"], alert["title"], alert["detail"], _text(alert["program"]),
                      alert["first_seen"].isoformat(timespec="seconds"),
                      alert["last_seen"].isoformat(timespec="seconds"),
                      "Active" if alert["active"] else "Cleared", alert["advice"]])
    table.sort(key=lambda r: (r[6] != "Active", SEVERITIES.index(r[0]), r[5]))
    return columns, table


def build_datasets(connection_rows, alerts, resolver=None):
    """Return {key: {"title", "columns", "rows"}} for every dataset in DATASETS."""
    builders = {
        "connections": lambda: _connections(connection_rows),
        "hosts": lambda: _hosts(connection_rows, resolver),
        "ports": lambda: _ports(connection_rows),
        "alerts": lambda: _alerts(alerts),
    }
    result = {}
    for key, title, _description in DATASETS:
        columns, table = builders[key]()
        result[key] = {"title": title, "columns": columns, "rows": table}
    return result


def _csv_safe(value):
    """Stop spreadsheets from running text as a formula. Text that starts with = + - or @ gets a leading quote."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def write_dataset(dataset, path, fmt, exported_at):
    path = Path(path)
    if fmt == "csv":
        # utf-8-sig adds a marker so Excel reads non-English characters correctly
        with open(path, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow(dataset["columns"])
            for row in dataset["rows"]:
                writer.writerow([_csv_safe(value) for value in row])
    elif fmt == "json":
        document = {
            "app": "%s %s" % (APP_NAME, __version__),
            "exported_at": exported_at.isoformat(timespec="seconds"),
            "dataset": dataset["title"],
            "row_count": len(dataset["rows"]),
            "rows": [dict(zip(dataset["columns"], row)) for row in dataset["rows"]],
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, ensure_ascii=False)
    else:
        raise ValueError("Unknown format: %s" % fmt)


def export(datasets, keys, folder, fmt, now=None):
    """Save the chosen datasets into folder, one file each. Returns the list of files written.

    Raises OSError if a file cannot be written."""
    now = now or datetime.now()
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    written = []
    for key in keys:
        path = folder / ("tracewire-%s-%s.%s" % (key, stamp, fmt))
        write_dataset(datasets[key], path, fmt, now)
        written.append(path)
    return written