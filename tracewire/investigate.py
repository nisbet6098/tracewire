"""Gathers everything Tracewire knows about one alert, for the Investigate window. No Qt code in here.

It only reads what is already on this computer: the live connection list, the history database, the saved
country/owner answers from the Locations page (no new lookups are made), and what Windows says about the program's
process. It never blocks, stops or changes anything; the point is to help you decide.

build_report() returns a plain dict of sections. report_text() turns it into text for the clipboard, and
report_html() into the page the Investigate window shows.
"""

import html
from datetime import datetime

from .history import when_text

MAX_LIVE_ROWS = 25        # live connections listed
MAX_HISTORY_ROWS = 15     # past addresses listed
MAX_PROCESSES = 3         # processes described when one program runs several copies
MAX_COMMAND = 300         # characters of a command line shown

DENIED = "Windows did not let Tracewire read this. Starting Tracewire as administrator may show it."

# Folders that ordinary installed programs do not run from. A program here is not proof of anything,
# but it is worth a second look. Checked against the lower-case path.
_UNUSUAL_FOLDERS = (
    ("\\appdata\\local\\temp\\", "a temporary folder"),
    ("\\windows\\temp\\", "the Windows temporary folder"),
    ("\\downloads\\", "your Downloads folder"),
    ("\\users\\public\\", "the shared Public folder"),
    ("\\$recycle.bin\\", "the Recycle Bin"),
)

# What each kind of alert suggests checking, by the first part of the alert's key
_CHECKS = {
    "exposed": "Did you turn on this sharing or remote feature on purpose? If not, switch it off in Windows or the "
               "program, or block the port in Windows Firewall.",
    "newlisten": "Is this a program you just started yourself (a test server, a game, a sync tool)? If you do not "
                 "recognise it, look at 'Runs from' and 'Started by' above.",
    "incoming": "Do you recognise the address that connected in? A connection from the internet into this service "
                "is only expected if you set it up.",
    "cleartext": "Does the program offer an encrypted option (HTTPS, SFTP, IMAPS)? Anything sent this way can be "
                 "read on the way.",
    "suspect": "Is this a tool you use on purpose (for example Tor or a security tool)? If not, find out what "
               "installed the program.",
    "burst": "Many hosts at once is normal for browsers, updaters and cloud sync, but unusual for most other programs.",
    "threat": "The address is on a threat feed. Check 'Runs from' and 'Started by' above: an unfamiliar program, "
              "or one in Downloads, Temp or AppData, is a strong warning sign. If in doubt, disconnect from the "
              "network and run a full antivirus scan; a known-good program reaching shared cloud hosting can "
              "occasionally match too.",
    "pastthreat": "This came from saved History. Check whether the program still contacts the address (its live "
                  "connections are above) and where it runs from. A connection made before the address was listed "
                  "can be innocent; one that carries on is not.",
    "badlookup": "Windows' DNS cache does not record which program looked the name up. Check the Connections page for "
                 "anything talking to the addresses it pointed to; a link clicked in an email or an advert can also "
                 "cause a lookup without anything being downloaded.",
    "latency": "Open the Latency page: the graph shows when it started and which target it starts at. A problem "
               "at your router usually means Wi-Fi or a cable; one that starts beyond it points to your provider.",
    "vuln": "Open Threat Center > Vulnerabilities and tick \"On this PC\": it lists each exploited flaw, what CISA "
            "says to do, and links to the vendor's advice. Updating the program (or Windows) is almost always the fix.",
}


def _kind(alert):
    key = alert.get("key")
    return key[0] if isinstance(key, tuple) and key else ""


def _clock(moment, now):
    if not isinstance(moment, datetime):
        return "-"
    if moment.date() == now.date():
        return moment.strftime("%H:%M:%S")
    return moment.strftime("%d %b %Y %H:%M")


def place_text(address, network, geo):
    """'United Kingdom - BT' for a saved answer, or a plain reason why there is none."""
    if network == "Local network":
        return "Your network"
    if network == "This computer":
        return "This computer"
    if network != "Internet":
        return "-"
    if geo is None:
        return "Not looked up"
    try:
        found, info = geo.get(address)
    except Exception:
        return "Not looked up"
    if not found:
        return "Not looked up yet"
    if not info:
        return "No information"
    where = info.get("city") and "%s, %s" % (info["city"], info["country"]) or info.get("country", "")
    return " - ".join(part for part in (where, info.get("org", "")) if part) or "No information"


def _network_of(address):
    # The same rule as connections.classify_address, kept here so this module needs no psutil import for it.
    from .connections import classify_address
    return classify_address(address)


def process_info(pid, psutil_module=None):
    """What Windows says about one process: {"pid", "name", "path", "command", "started", "parent"}.
    Anything Windows refuses is set to DENIED."""
    if psutil_module is None:
        import psutil as psutil_module
    info = {"pid": pid, "name": "-", "path": "-", "command": "-", "started": "-", "parent": "-"}
    try:
        process = psutil_module.Process(pid)
    except psutil_module.NoSuchProcess:
        info["name"] = "(the process has ended)"
        return info
    except psutil_module.Error:
        info["name"] = DENIED
        return info

    def ask(getter):
        try:
            return getter()
        except psutil_module.AccessDenied:
            return DENIED
        except psutil_module.Error:
            return "-"

    info["name"] = ask(process.name) or "-"
    info["path"] = ask(process.exe) or "-"
    command = ask(process.cmdline)
    if isinstance(command, list):
        command = " ".join(command) or "-"
    info["command"] = command if len(command) <= MAX_COMMAND else command[: MAX_COMMAND - 3] + "..."
    started = ask(process.create_time)
    info["started"] = datetime.fromtimestamp(started).strftime("%d %b %Y %H:%M:%S") if isinstance(started, float) else started

    def parent():
        ppid = process.ppid()
        if not ppid:
            return "-"
        try:
            return "%s (PID %d)" % (psutil_module.Process(ppid).name(), ppid)
        except psutil_module.NoSuchProcess:
            return "PID %d (has ended)" % ppid

    info["parent"] = ask(parent)
    return info


def unusual_folder(path):
    """A plain description of an unusual folder the path is in, or ''."""
    lower = "\\" + str(path).lower().replace("/", "\\")
    for marker, description in _UNUSUAL_FOLDERS:
        if marker in lower:
            return description
    return ""


def build_report(alert, rows, history_db=None, geo=None, now=None, processes=None, names=None):
    """alert: one alert dict from the alert engine. rows: the latest connection rows.
    history_db: a HistoryDB or None. geo: a GeoCache (only .get is used) or None. names: a dnscache.DnsNames, so
    addresses show the names they were looked up as.
    processes: {pid: process_info dict}; looked up here when None (tests pass their own)."""
    now = now or datetime.now()
    program = alert.get("program", "") or "-"
    sections = []
    latency_alert = _kind(alert) in ("latency", "vuln")  # about the network or installed software, not a connection
    vuln_alert = _kind(alert) == "vuln"

    # 1. The alert itself
    sections.append({
        "heading": "The alert",
        "facts": [
            ("Severity", alert.get("severity", "-")),
            ("Status", "Active" if alert.get("active") else "Cleared"),
            ("Program" if not latency_alert else "About",
             program if not latency_alert else (program if vuln_alert else "Your network")),
            ("First seen", _clock(alert.get("first_seen"), now)),
            ("Last seen", _clock(alert.get("last_seen"), now)),
            ("What happened", alert.get("detail", "-")),
            ("Advice", alert.get("advice", "-")),
        ],
    })
    if latency_alert:  # programs, connections and history do not apply to a network slowdown
        sections.append({"heading": "Things to check", "facts": [], "bullets": True,
                         "notes": [_CHECKS["vuln"],
                                   "Ignore hides future alerts about this program's flaws; it does not change or "
                                   "update anything."] if vuln_alert else
                                  [_CHECKS["latency"],
                                   "Only use Ignore once you know the cause. It hides future latency alerts of this "
                                   "kind; it does not change anything on your network."]})
        return {"title": "%s: %s" % (alert.get("severity", ""), alert.get("title", "")),
                "made": now.strftime("%d %b %Y %H:%M:%S"), "sections": sections}

    # 2. The program right now
    mine = [row for row in rows if row["cells"][0] == program]
    pids = sorted({row["key"][5] for row in mine if row["key"][5]})
    listening = sorted({row["cells"][3] for row in mine if row["listening"]})
    talking = [row for row in mine if not row["listening"]]
    internet = sum(1 for row in talking if row["cells"][7] == "Internet")
    local = sum(1 for row in talking if row["cells"][7] == "Local network")
    if processes is None:
        processes = {pid: process_info(pid) for pid in pids[:MAX_PROCESSES]}

    facts = [
        ("Running copies", ", ".join("PID %d" % pid for pid in pids) if pids else "None with connections right now"),
        ("Connections now", "%d (%d to the internet, %d on your network)" % (len(talking), internet, local)),
        ("Listening on", ", ".join(listening) if listening else "Nothing"),
    ]
    notes = []
    for pid in pids[:MAX_PROCESSES]:
        info = processes.get(pid) or {}
        label = "" if len(pids) == 1 else " (PID %d)" % pid
        facts += [
            ("Runs from" + label, info.get("path", "-")),
            ("Command line" + label, info.get("command", "-")),
            ("Started" + label, info.get("started", "-")),
            ("Started by" + label, info.get("parent", "-")),
        ]
        folder = unusual_folder(info.get("path", ""))
        if folder:
            notes.append("PID %d runs from %s. Installed programs normally live in Program Files or Windows; a program "
                         "running from %s is worth a closer look (it may still be fine, such as something you just "
                         "downloaded on purpose)." % (pid, folder, folder))
    if len(pids) > MAX_PROCESSES:
        notes.append("Only the first %d copies are described." % MAX_PROCESSES)
    if not mine:
        notes.append("%s has no connections or open ports right now. It may have closed, or the alert may have "
                     "cleared." % program)

    live_rows = []
    for row in sorted(mine, key=lambda r: (not r["listening"], r["cells"][7] != "Internet", r["cells"][4])):
        protocol, _local, _lport, address, _port, _pid = row["key"]
        live_rows.append([
            protocol,
            row["cells"][3],
            "Listening" if row["listening"] else (
                row["cells"][4] + (" (%s)" % names.names_for(address)[0] if names and names.names_for(address) else "")),
            row["cells"][5],
            row["cells"][7] if not row["listening"] else "-",
            "-" if row["listening"] else place_text(address, row["cells"][7], geo),
            row["cells"][6],
        ])
    if len(live_rows) > MAX_LIVE_ROWS:
        notes.append("Showing %d of %d live connections." % (MAX_LIVE_ROWS, len(live_rows)))
    sections.append({
        "heading": "%s right now" % program,
        "facts": facts,
        "notes": notes,
        "table": {"columns": ["Protocol", "Local", "Remote", "Service", "Where", "Country / owner", "Status"],
                  "rows": live_rows[:MAX_LIVE_ROWS]},
    })

    # 3. History
    history_facts, history_rows, history_notes = [], [], []
    past = []
    if history_db is None or not getattr(history_db, "working", False):
        history_notes.append("History is not available, so past contacts cannot be shown.")
    else:
        try:
            past = history_db.contacts_for(program)
        except Exception:
            past = []
            history_notes.append("History could not be read.")
    if past:
        addresses = {entry["address"] for entry in past}
        history_facts = [
            ("Addresses contacted", "%d%s" % (len(addresses), "+" if len(past) >= history_db.CONTACTS_LIMIT else "")),
            ("First recorded", when_text(min(entry["first_seen"] for entry in past), now)),
            ("Last recorded", when_text(max(entry["last_seen"] for entry in past), now)),
        ]
        for entry in past[:MAX_HISTORY_ROWS]:
            network = _network_of(entry["address"])
            history_rows.append([
                names.label(entry["address"]) if names else entry["address"], str(entry["port"]), entry["protocol"],
                place_text(entry["address"], network, geo),
                when_text(entry["first_seen"], now), when_text(entry["last_seen"], now),
            ])
        if len(past) > MAX_HISTORY_ROWS:
            history_notes.append("Showing the %d most recent of %d. The History page has the full list."
                                 % (MAX_HISTORY_ROWS, len(past)))
    elif not history_notes:
        history_notes.append("No past connections from %s are recorded. History is saved once a minute, and only "
                             "connections to other computers (not listening ports) are kept." % program)
    sections.append({
        "heading": "%s in your history" % program,
        "facts": history_facts,
        "notes": history_notes,
        "table": {"columns": ["Address", "Port", "Protocol", "Country / owner", "First seen", "Last seen"],
                  "rows": history_rows} if history_rows else None,
    })

    # 4. Things to check
    checks = []
    if _CHECKS.get(_kind(alert)):
        checks.append(_CHECKS[_kind(alert)])
    checks.append("Check that \"Runs from\" is where you expect this program to be installed.")
    places = [row[5] for row in live_rows] + [row[3] for row in history_rows]
    if any(place.startswith("Not looked up") for place in places):
        checks.append("Some internet addresses have no owner yet. Turn on lookups on the Locations page to see who "
                      "owns them.")
    checks.append("Only use Ignore or Trust once you know what this is. They hide future alerts; they do not "
                  "change anything on your computer.")
    sections.append({"heading": "Things to check", "facts": [], "notes": checks, "bullets": True})

    return {
        "title": "%s: %s" % (alert.get("severity", ""), alert.get("title", "")),
        "made": now.strftime("%d %b %Y %H:%M:%S"),
        "sections": sections,
    }


def report_text(report):
    """The report as plain text, for the clipboard (notes, tickets, emails)."""
    lines = ["Tracewire investigation - %s" % report["title"], "Made %s" % report["made"], ""]
    for section in report["sections"]:
        lines.append(section["heading"].upper())
        width = max((len(label) for label, _ in section.get("facts", [])), default=0)
        for label, value in section.get("facts", []):
            lines.append("  %s  %s" % (label.ljust(width), value))
        table = section.get("table")
        if table and table["rows"]:
            lines.append("  " + " | ".join(table["columns"]))
            for row in table["rows"]:
                lines.append("  " + " | ".join(row))
        for note in section.get("notes", []):
            lines.append("  - " + note)
        lines.append("")
    lines.append("Tracewire reads connections and ports only, not what is inside the traffic.")
    return "\n".join(lines)


def report_html(report, palette):
    """The report as simple HTML for the Investigate window. palette: the theme colours (theme.PALETTE)."""
    e = html.escape
    out = [
        "<html><body style='color:%s;'>" % palette["text"],
        "<p style='color:%s;'>Made %s. Tracewire reads connections and ports only, not what is inside the traffic. "
        "Nothing here changes anything on your computer.</p>" % (palette["muted"], e(report["made"])),
    ]
    for section in report["sections"]:
        out.append("<h3 style='color:%s; margin-top:14px;'>%s</h3>" % (palette["accent"], e(section["heading"])))
        if section.get("facts"):
            out.append("<table cellspacing='0' cellpadding='3'>")
            for label, value in section["facts"]:
                out.append("<tr><td style='color:%s; padding-right:16px; white-space:nowrap;' valign='top'>%s</td>"
                           "<td>%s</td></tr>" % (palette["muted"], e(label), e(str(value))))
            out.append("</table>")
        table = section.get("table")
        if table and table["rows"]:
            out.append("<table cellspacing='0' cellpadding='4' width='100%%' style='margin-top:6px;'><tr>")
            for column in table["columns"]:
                out.append("<th align='left' style='color:%s; border-bottom:1px solid %s;'>%s</th>"
                           % (palette["muted"], palette["line"], e(column)))
            out.append("</tr>")
            for number, row in enumerate(table["rows"]):
                shade = " style='background:%s;'" % palette["row_alt"] if number % 2 else ""
                out.append("<tr%s>%s</tr>" % (shade, "".join("<td>%s</td>" % e(cell) for cell in row)))
            out.append("</table>")
        notes = section.get("notes", [])
        if notes and section.get("bullets"):
            out.append("<ul>%s</ul>" % "".join("<li>%s</li>" % e(note) for note in notes))
        else:
            for note in notes:
                out.append("<p style='color:%s;'>%s</p>" % (palette["warn"] if "worth a closer look" in note
                                                            else palette["muted"], e(note)))
    out.append("</body></html>")
    return "\n".join(out)
