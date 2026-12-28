"""Alert rules, and the engine that tracks alerts over time. No Qt code in here.

The rules look at connections and ports only. They cannot see inside the traffic, so an alert is a
reason to take a look, not proof that something is wrong."""

import ipaddress
from datetime import datetime

from .protocols import _is_live
from .services import COMMON_PORTS

SEVERITIES = ("High", "Medium", "Low")
_RANK = {name: number for number, name in enumerate(SEVERITIES)}

BURST_HOSTS = 60          # one program talking to this many different internet hosts at once
CLEAR_AFTER_MISSES = 2    # an alert is marked cleared after this many checks in a row without it
MAX_CLEARED = 300         # how many cleared alerts to remember
EPHEMERAL_START = 49152   # ports from here up are picked at random by programs

# Services that send everything, including passwords, without encryption: port -> (name, severity on the internet)
CLEARTEXT = {
    21: ("FTP", "High"),
    23: ("Telnet", "High"),
    69: ("TFTP", "High"),
    110: ("POP3 email", "Medium"),
    143: ("IMAP email", "Medium"),
    80: ("HTTP web", "Low"),
}

# Ports that should not be open to other computers unless you meant it: port -> (name, severity)
EXPOSED = {
    21: ("FTP", "High"),
    23: ("Telnet", "High"),
    3389: ("Remote Desktop", "High"),
    5900: ("VNC remote screen", "High"),
    139: ("NetBIOS file sharing", "Medium"),
    445: ("File sharing (SMB)", "Medium"),
    3306: ("MySQL database", "Medium"),
    5432: ("PostgreSQL database", "Medium"),
    5985: ("Windows remote management", "Medium"),
}

# Destination ports that malware and anonymising tools are known to use: port -> (severity, what it is linked to)
SUSPECT = {
    4444: ("Medium", "the Metasploit hacking toolkit (its default port)"),
    12345: ("Medium", "the NetBus remote-control trojan"),
    31337: ("Medium", "the 'Back Orifice' backdoor"),
    6667: ("Low", "IRC chat, which botnets often use to take orders"),
    9001: ("Low", "Tor relays"),
    9050: ("Low", "the Tor anonymising proxy"),
}

_ADVICE = {
    "cleartext": (
        "Anyone on the same network path can read this traffic, including usernames and passwords. "
        "Switch the program to the encrypted version (SFTP, SSH, IMAPS, POP3S or HTTPS) if it offers one."
    ),
    "exposed": (
        "This port accepts connections from other computers. If you do not use it on purpose, turn the "
        "feature off in Windows or the program, or block the port in Windows Firewall."
    ),
    "incoming": (
        "A computer on the internet is connected to a service that is meant for trusted users. If you did "
        "not set this up, close the service or block the port in Windows Firewall, and change any passwords it uses."
    ),
    "suspect": (
        "Legitimate software sometimes uses this port too, so it is not proof of a problem. If you do not "
        "recognise the program, look it up and run a malware scan."
    ),
    "burst": (
        "File-sharing programs and some tools behave like this normally. If you do not recognise the "
        "program, or you were not using it, check what it is."
    ),
    "newlisten": (
        "A program started accepting connections from other computers after Tracewire started. This is "
        "usually a game, chat or sharing app. If you do not recognise the program, look it up."
    ),
}


def _lower(severity):
    """One step less serious (used when the other computer is on your own network, not the internet)."""
    return SEVERITIES[min(_RANK[severity] + 1, 2)]


def _is_loopback(address):
    """True for an address that only this computer can reach, such as 127.0.0.1."""
    try:
        return ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return True  # unknown address: do not raise an alarm over something we cannot read


def find_alerts(rows, burst_hosts=BURST_HOSTS):
    """Apply the rules that need only the current connections. Returns {alert key: alert}.

    burst_hosts: how many different internet hosts one program must talk to before it counts as a burst."""
    found = {}
    hosts_by_program = {}
    connections_by_program = {}

    def add(key, severity, title, program, detail, kind, remote=""):
        item = found.get(key)
        if item is None:
            item = found[key] = {
                "key": key, "severity": severity, "title": title, "program": program,
                "template": detail, "advice": _ADVICE[kind], "count": 0, "example": remote,
            }
        item["count"] += 1

    for row in rows:
        protocol, local_address, local_port, remote_address, remote_port, _pid = row["key"]
        program = row["cells"][0]
        network = row["cells"][7]

        if row["listening"]:
            if local_port in EXPOSED and not _is_loopback(local_address):
                name, severity = EXPOSED[local_port]
                add(("exposed", protocol, local_port), severity, "%s port is open to the network" % name,
                    program, "%s is accepting connections on %s port %d." % (program, protocol, local_port), "exposed")
            continue
        if not _is_live(row):
            continue

        if network == "Internet" and local_port in EXPOSED and remote_port not in COMMON_PORTS and remote_port > 1023:
            name, _severity = EXPOSED[local_port]
            add(("incoming", protocol, local_port, remote_address), "High", "Internet connection into %s" % name,
                program, "%s is connected to your %s service." % (remote_address, name), "incoming", remote_address)

        if network in ("Internet", "Local network") and local_port not in COMMON_PORTS and remote_port in CLEARTEXT:
            name, severity = CLEARTEXT[remote_port]
            if network == "Local network":
                # Plain web traffic inside your own network is normal, so only the serious services count there.
                severity = None if severity == "Low" else _lower(severity)
            if severity:
                where = "the internet" if network == "Internet" else "your local network"
                add(("cleartext", program, remote_port, network), severity, "Unencrypted %s traffic" % name,
                    program, "%s has {n} connection{s} to %s using %s with no encryption, for example to {example}."
                    % (program, where, name), "cleartext", remote_address)

        if network == "Internet" and remote_port in SUSPECT:
            severity, known_for = SUSPECT[remote_port]
            add(("suspect", program, remote_port), severity, "Connection to port %d" % remote_port,
                program, "%s has {n} connection{s} to port %d, which is linked to %s. For example to {example}."
                % (program, remote_port, known_for), "suspect", remote_address)

        if network == "Internet":
            hosts_by_program.setdefault(program, set()).add(remote_address)
            connections_by_program[program] = connections_by_program.get(program, 0) + 1

    for program, hosts in hosts_by_program.items():
        if len(hosts) >= burst_hosts:
            found[("burst", program)] = {
                "key": ("burst", program), "severity": "Medium", "title": "Many connections at once",
                "program": program, "template": "", "advice": _ADVICE["burst"], "count": 0, "example": "",
                "detail": "%s has %d connections to %d different internet hosts."
                % (program, connections_by_program[program], len(hosts)),
            }

    for item in found.values():
        if "detail" not in item:
            count = item["count"]
            item["detail"] = (item["template"].replace("{n}", str(count))
                              .replace("{s}", "" if count == 1 else "s")
                              .replace("{example}", item["example"]))
        del item["template"], item["count"], item["example"]
    return found


def _listener_keys(rows):
    """Programs that accept connections from other computers: {(transport, port, program): port}."""
    result = {}
    for row in rows:
        if row["listening"] and not _is_loopback(row["key"][1]):
            result[(row["key"][0], row["key"][2], row["cells"][0])] = row["key"][2]
    return result


class AlertEngine:
    """Keeps every alert it has seen, marks the ones that are still happening as active,
    and marks the ones that have stopped as cleared."""

    def __init__(self, rules=None):
        self.rules = rules     # your own rules (see alert_rules.py), or None to show everything
        self.alerts = {}
        # Alerts raised by other monitors (latency, threat feeds), {source: {key: alert}}. They are checked on every
        # evaluate like the rest, so they clear the same way once their monitor stops reporting them.
        self.external = {}
        self._baseline = None  # listening ports that already existed when we started

    def evaluate(self, rows, now=None):
        now = now or datetime.now()
        found = find_alerts(rows, self.rules.burst_hosts if self.rules else BURST_HOSTS)
        for alerts in self.external.values():
            found.update(alerts)

        listeners = _listener_keys(rows)
        if self._baseline is None:
            self._baseline = set(listeners)
        else:
            for (protocol, port, program) in listeners:
                if (protocol, port, program) in self._baseline or port in EXPOSED:
                    continue
                key = ("newlisten", protocol, port, program)
                found[key] = {
                    "key": key,
                    "severity": "Medium" if port < EPHEMERAL_START else "Low",
                    "title": "New port opened to the network",
                    "program": program,
                    "detail": "%s started accepting connections on %s port %d." % (program, protocol, port),
                    "advice": _ADVICE["newlisten"],
                }

        if self.rules is not None:
            # Alerts you have chosen to hide never appear, and ones already on the list are removed.
            found = {key: alert for key, alert in found.items() if not self.rules.hides(alert)}
            for key in [key for key, alert in self.alerts.items() if self.rules.hides(alert)]:
                del self.alerts[key]

        for key, alert in self.alerts.items():
            if key not in found:
                alert["missed"] += 1
                if alert["missed"] >= CLEAR_AFTER_MISSES:
                    alert["active"] = False

        for key, alert in found.items():
            current = self.alerts.get(key)
            if current is None:
                self.alerts[key] = dict(alert, first_seen=now, last_seen=now, active=True, missed=0)
            else:
                current.update(alert)
                current.update(last_seen=now, active=True, missed=0)

        cleared = sorted((a for a in self.alerts.values() if not a["active"]), key=lambda a: a["last_seen"])
        for alert in cleared[: max(0, len(cleared) - MAX_CLEARED)]:
            del self.alerts[alert["key"]]

    def set_external(self, source, alerts):
        """Another monitor reports its current alerts ({key: alert}); an empty dict means none from it."""
        self.external[source] = dict(alerts)

    def active_counts(self):
        counts = {name: 0 for name in SEVERITIES}
        for alert in self.alerts.values():
            if alert["active"]:
                counts[alert["severity"]] += 1
        return counts

    def clear_history(self):
        """Forget alerts that have stopped. Alerts that are still happening stay."""
        for key in [k for k, a in self.alerts.items() if not a["active"]]:
            del self.alerts[key]

    def rows(self, now=None):
        return alert_rows(self.alerts.values(), now)


def _clock(moment, now):
    if moment.date() == now.date():
        return moment.strftime("%H:%M:%S")
    return moment.strftime("%d %b %H:%M")


def alert_rows(alerts, now=None):
    """Turn alerts into table rows (see RowTableModel for the row format)."""
    now = now or datetime.now()
    result = []
    for alert in alerts:
        active = alert["active"]
        status = "Active" if active else "Cleared"
        cells = [alert["severity"], alert["title"], alert["detail"], alert["program"],
                 _clock(alert["first_seen"], now), _clock(alert["last_seen"], now), status]
        result.append({
            "key": alert["key"],
            "severity": alert["severity"],
            "program": alert["program"],
            "active": active,
            "title": alert["title"],
            "advice": alert["advice"],
            "detail": alert["detail"],
            "cells": cells,
            # Active alerts sort above cleared ones; within each, High comes first.
            "sort": [_RANK[alert["severity"]] + (0 if active else 3), alert["title"].lower(), alert["detail"].lower(),
                     alert["program"].lower(), int(alert["first_seen"].timestamp()),
                     int(alert["last_seen"].timestamp()), 0 if active else 1],
            "search": " ".join([alert["severity"], alert["title"], alert["detail"], alert["program"], status]).lower(),
        })
    return result