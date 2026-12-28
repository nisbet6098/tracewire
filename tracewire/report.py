"""Case reports: one Threat Center case written up as a single HTML page you can open in any browser, print, or save
as a PDF (Print, then "Save as PDF" / "Microsoft Print to PDF"). No Qt code in here.

The page is self-contained (styles and any logo are inside the file), so it can be emailed or kept with job notes.
It is laid out for A4 paper, in light colours whatever Tracewire's theme is.

What goes in: the case (status, outcome, severity, summary), its detections, the evidence gathered (file hashes,
signature, folder), every indicator, the response checklist, the timeline, and credits for any threat feed that
contributed (abuse.ch and Spamhaus ask for credit). Optional branding adds your company name, website, logo, the
analyst and who the report is for. A TLP marking (the Traffic Light Protocol used by NCSC and FIRST) says how
widely the report may be shared.
"""

import base64
import html
import mimetypes
import re
import socket
from datetime import datetime
from pathlib import Path

from . import cases as C
from . import evidence as E

TLP = {  # marking -> (text colour, background, meaning)
    "TLP:CLEAR": ("#000000", "#ffffff", "Can be shared freely."),
    "TLP:GREEN": ("#33ff00", "#000000", "Can be shared within the recipient's community, not publicly."),
    "TLP:AMBER": ("#ffc000", "#000000", "Only for the recipient's organisation and its clients who need to know."),
    "TLP:AMBER+STRICT": ("#ffc000", "#000000", "Only for the recipient's organisation."),
    "TLP:RED": ("#ff2b2b", "#000000", "Only for the named recipients. Not to be shared further."),
}
TLP_DEFAULT = "TLP:AMBER"
MAX_LOGO_BYTES = 1024 * 1024
FEED_KINDS = ("threat", "pastthreat", "badlookup")

SEVERITY_COLOUR = {"High": "#c62828", "Medium": "#e08a00", "Low": "#2e7d32"}
STATUS_COLOUR = {C.OPEN: "#c62828", C.CONTAINED: "#e08a00", C.CLOSED: "#2e7d32"}

_STYLE = """
@page { size: A4; margin: 16mm 14mm 18mm 14mm; }
* { box-sizing: border-box; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
body { font-family: "Segoe UI", Arial, sans-serif; font-size: 10.5pt; color: #1b1f24; margin: 0; background: #ffffff; }
.page { max-width: 190mm; margin: 0 auto; padding: 10mm 0; }
.tlp { display: inline-block; font-weight: 700; padding: 2px 8px; border-radius: 3px; font-size: 9.5pt; letter-spacing: .5px; }
.tlpline { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; font-size: 9pt; color: #5b6470; }
header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 3px solid #1b1f24; padding-bottom: 10px; margin-bottom: 14px; }
header .brand { font-size: 13pt; font-weight: 700; }
header .brand small { display: block; font-size: 9pt; font-weight: 400; color: #5b6470; }
header img { max-height: 54px; max-width: 200px; display: block; }
header .plate { background: #14213a; padding: 8px 14px; border-radius: 6px; }
h1 { font-size: 18pt; margin: 0 0 4px 0; }
h2 { font-size: 12.5pt; margin: 18px 0 6px 0; padding-bottom: 3px; border-bottom: 1px solid #d5d9df; page-break-after: avoid; }
p { margin: 4px 0; }
.muted { color: #5b6470; }
.facts { display: grid; grid-template-columns: max-content 1fr max-content 1fr; gap: 3px 14px; margin: 10px 0; font-size: 10pt; }
.facts b { color: #5b6470; font-weight: 600; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 10px; color: #fff; font-size: 9pt; font-weight: 600; }
table { width: 100%; border-collapse: collapse; margin: 4px 0 6px 0; font-size: 9.5pt; }
th { text-align: left; background: #eef1f5; color: #39424e; font-weight: 600; padding: 4px 6px; border-bottom: 1px solid #c9ced6; }
td { padding: 4px 6px; border-bottom: 1px solid #e6e9ee; vertical-align: top; }
tr { page-break-inside: avoid; }
.keep { break-inside: avoid; page-break-inside: avoid; }
.mono { font-family: Consolas, "Courier New", monospace; font-size: 9pt; word-break: break-all; }
.summary { white-space: pre-wrap; background: #f6f8fa; border-left: 3px solid #1b1f24; padding: 8px 10px; }
.file { border: 1px solid #d5d9df; border-radius: 4px; padding: 8px 10px; margin: 6px 0; page-break-inside: avoid; }
.bad { color: #c62828; } .warn { color: #a86400; } .ok { color: #2e7d32; }
.check { font-family: "Segoe UI Symbol", "Segoe UI", sans-serif; width: 18px; }
a { color: #0b57d0; text-decoration: none; }
footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #d5d9df; font-size: 8.5pt; color: #5b6470; }
@media print { .page { padding: 0; } a { color: #1b1f24; } }
"""


def _e(text):
    return html.escape(str(text if text is not None else ""))


def _when(text):
    """'2026-12-05 21:00:00' or '2026-12-05T21:00:00' -> '05 Dec 2026 21:00'."""
    text = str(text or "").replace("T", " ")[:19]
    for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, pattern).strftime("%d %b %Y %H:%M")
        except ValueError:
            continue
    return text or "-"


def _span(first, last):
    """First and last seen in a table cell: '05 Dec 2026 21:00' and, when later, 'to 05 Dec 2026 21:40' below it."""
    start, end = _when(first), _when(last)
    return _e(start) if end == start else "%s<br><span class='muted'>to %s</span>" % (_e(start), _e(end))


def logo_data_uri(path):
    """A logo file as a data URI (so the report stays one file), or '' if it cannot be used."""
    if not path:
        return ""
    try:
        file = Path(path)
        if not file.is_file() or file.stat().st_size > MAX_LOGO_BYTES:
            return ""
        kind = mimetypes.guess_type(file.name)[0] or ""
        if kind not in ("image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp"):
            return ""
        return "data:%s;base64,%s" % (kind, base64.b64encode(file.read_bytes()).decode("ascii"))
    except OSError:
        return ""


LOGO_BACKGROUNDS = ("Automatic", "Light", "Dark")


def is_light_logo(pixels):
    """True if a logo's visible pixels are mostly very light (a white logo made for dark backgrounds), so the report
    shows it on a dark panel. pixels: (red, green, blue, alpha) values, 0-255, from a small copy of the image."""
    visible = [(r, g, b) for r, g, b, a in pixels if a > 60]
    if len(visible) < 5:
        return False
    light = sum(1 for r, g, b in visible if 0.299 * r + 0.587 * g + 0.114 * b > 215)
    return light / len(visible) > 0.6


def file_name(case):
    """A safe default file name: 'Tracewire case 1 - evil.exe talking to QakBot C2.html'."""
    title = re.sub(r'[<>:"/\\|?*\x00-\x1f]', " ", case.get("title") or "")
    title = re.sub(r"\s+", " ", title).strip(" .")[:60]
    return "Tracewire case %d%s.html" % (case["id"], (" - " + title) if title else "")


def build(case, detections, results, entries, options=None, credits=(), computer=None, now=None):
    """The report page as HTML text.
    case: CaseStore.get(); detections: the case's detection dicts; results: CaseStore.evidence();
    entries: cases.timeline() (with or without History); credits: threatfeeds.credits() lines;
    options: {"tlp", "branding", "company", "website", "logo", "analyst", "client"}."""
    options = options or {}
    now = now or datetime.now()
    computer = computer if computer is not None else socket.gethostname()
    tlp = options.get("tlp") if options.get("tlp") in TLP else TLP_DEFAULT
    fg, bg, tlp_meaning = TLP[tlp]
    tlp_badge = "<span class='tlp' style='color:%s; background:%s;'>%s</span>" % (fg, bg, tlp)
    parts = ["<!DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>",
             "<title>%s</title><style>%s</style></head><body><div class='page'>"
             % (_e("Case #%d: %s" % (case["id"], case["title"])), _STYLE),
             "<div class='tlpline'>%s<span>%s</span></div>" % (tlp_badge, _e(tlp_meaning))]

    # Header: branding, or plain Tracewire
    branded = bool(options.get("branding"))
    company = (options.get("company") or "").strip() if branded else ""
    website = (options.get("website") or "").strip() if branded else ""
    logo = logo_data_uri(options.get("logo")) if branded else ""
    left = "<div class='brand'>%s<small>%s</small></div>" % (
        _e(company or "Tracewire"), _e(website if company else "Network monitoring and threat investigation"))
    if logo and options.get("logo_plate"):
        right = "<div class='plate'><img src='%s' alt=''></div>" % logo   # a white logo needs a dark background
    elif logo:
        right = "<img src='%s' alt=''>" % logo
    else:
        right = "<div class='muted' style='text-align:right;'>Incident report<br>%s</div>" % _e(_when(now.strftime("%Y-%m-%d %H:%M:%S")))
    parts.append("<header>%s%s</header>" % (left, right))

    # Title and key facts
    status_text = C.STATUS_TEXT.get(case["status"], case["status"])
    parts.append("<h1>Case #%d: %s</h1>" % (case["id"], _e(case["title"])))
    facts = [
        ("Status", "<span class='pill' style='background:%s;'>%s</span>%s" % (
            STATUS_COLOUR.get(case["status"], "#5b6470"), _e(status_text),
            (" &nbsp;%s" % _e(case["outcome"])) if case.get("outcome") else "")),
        ("Severity", "<span class='pill' style='background:%s;'>%s</span>" % (
            SEVERITY_COLOUR.get(case["severity"], "#5b6470"), _e(case["severity"]))),
        ("Opened", _e(_when(case["created"]))),
        ("Closed" if case.get("closed") else "Last updated", _e(_when(case.get("closed") or case["updated"]))),
        ("Computer", _e(computer or "-")),
        ("Report made", _e(_when(now.strftime("%Y-%m-%d %H:%M:%S")))),
    ]
    if branded and (options.get("analyst") or "").strip():
        facts.append(("Analyst", _e(options["analyst"].strip())))
    if branded and (options.get("client") or "").strip():
        facts.append(("Prepared for", _e(options["client"].strip())))
    parts.append("<div class='facts'>%s</div>" % "".join("<b>%s</b><span>%s</span>" % fact for fact in facts))

    # Summary
    parts.append("<h2>Summary</h2>")
    if (case.get("summary") or "").strip():
        parts.append("<div class='summary'>%s</div>" % _e(case["summary"].strip()))
    else:
        parts.append("<p class='muted'>No summary was written for this case.</p>")

    # Detections
    parts.append("<h2>Detections</h2>")
    if detections:
        rows = []
        rank = {"High": 0, "Medium": 1, "Low": 2}
        for item in sorted(detections, key=lambda d: (rank.get(d["severity"], 9), d.get("first_seen") or "")):
            rows.append("<tr><td><span class='pill' style='background:%s;'>%s</span></td><td><b>%s</b><br>%s%s</td>"
                        "<td>%s</td><td style='white-space:nowrap;'>%s</td><td>%s</td></tr>" % (
                            SEVERITY_COLOUR.get(item["severity"], "#5b6470"), _e(item["severity"]), _e(item["title"]),
                            _e(item.get("detail", "")),
                            ("<br><span class='muted'>Advice: %s</span>" % _e(item["advice"])) if item.get("advice") else "",
                            _e(item.get("program") or "-"), _span(item.get("first_seen"), item.get("last_seen")),
                            _e(item.get("times", ""))))
        parts.append("<table><tr><th>Severity</th><th>Detection</th><th>Program</th><th>First / last seen</th>"
                     "<th>Times</th></tr>%s</table>" % "".join(rows))
    else:
        parts.append("<p class='muted'>The detections in this case are no longer in the detection list.</p>")

    # Evidence
    parts.append("<h2>Evidence</h2>")
    if results:
        for result in results:
            lines = ["<b class='mono' style='font-size:9.5pt;'>%s</b> <span class='muted'>(examined %s)</span>"
                     % (_e(result.get("path")), _e(_when(result.get("saved") or result.get("checked"))))]
            if result.get("sha256"):
                lines.append("SHA-256: <span class='mono'>%s</span>" % _e(result["sha256"]))
            if result.get("md5"):
                lines.append("MD5: <span class='mono'>%s</span>" % _e(result["md5"]))
            if result.get("size") is not None and result.get("modified"):
                lines.append("<span class='muted'>%s bytes, last changed %s</span>" % (
                    "{:,}".format(result["size"]), _e(result["modified"])))
            for level, text in E.file_findings(result):
                lines.append("<span class='%s'>%s %s</span>" % (level, "&#10003;" if level == "ok" else "&#9888;", _e(text)))
            parts.append("<div class='file'>%s</div>" % "<br>".join(lines))
    else:
        parts.append("<p class='muted'>No program files were examined for this case.</p>")

    found = E.indicators(detections, results)
    if found:
        rows = []
        for indicator in found:
            links = E.lookup_links(indicator)
            rows.append("<tr><td style='white-space:nowrap;'>%s</td><td class='mono'>%s</td><td>%s</td></tr>" % (
                _e(indicator["type"]), _e(indicator["value"]),
                " &middot; ".join("<a href='%s'>%s</a>" % (_e(url), _e(site)) for site, url in links) or "-"))
        parts.append("<p style='margin-top:10px;'><b>Indicators</b></p><table><tr><th>Type</th><th>Value</th>"
                     "<th>Look up</th></tr>%s</table>" % "".join(rows))

    # Checklist
    checklist = case.get("checklist") or []
    parts.append("<div class='keep'><h2>Response checklist</h2>")  # kept on one page with its heading
    if checklist:
        done = sum(1 for step in checklist if step["done"])
        parts.append("<p class='muted'>%d of %d steps done.</p>" % (done, len(checklist)))
        parts.append("<table>%s</table>" % "".join(
            "<tr><td class='check %s'>%s</td><td>%s</td><td class='muted' style='white-space:nowrap;'>%s</td></tr>" % (
                "ok" if step["done"] else "muted", "&#9745;" if step["done"] else "&#9744;", _e(step["item"]),
                _e("Done %s" % _when(step["done_at"])) if step["done"] else "Not done")
            for step in checklist))
    parts.append("</div>")

    # Timeline
    parts.append("<h2>Timeline</h2>")
    if entries:
        parts.append("<table><tr><th style='width:30mm;'>When</th><th style='width:42mm;'>Source</th><th>What happened</th>"
                     "</tr>%s</table>" % "".join(
                         "<tr><td style='white-space:nowrap;'>%s</td><td class='muted'>%s</td><td>%s</td></tr>"
                         % (_e(_when(ts)), _e(source[:50]), _e(text)) for ts, source, text in entries))
    else:
        parts.append("<p class='muted'>Nothing recorded.</p>")

    # Footer
    notes = ["Made with Tracewire on %s. Tracewire watches and reports; it never blocks, quarantines or changes "
             "anything. Every response step above was carried out, and ticked, by the analyst."
             % _e(_when(now.strftime("%Y-%m-%d %H:%M:%S")))]
    if credits:
        notes.append("Threat intelligence: %s" % " ".join(_e(line) for line in credits))
    notes.append("Lookup links go to third-party sites and were not checked automatically.")
    parts.append("<footer>%s<br>%s</footer>" % ("<br>".join(notes), tlp_badge))
    parts.append("</div></body></html>")
    return "".join(parts)


def used_feeds(detections, results):
    """True if a threat feed contributed to the case (so its credit belongs in the report)."""
    return any(item.get("kind") in FEED_KINDS for item in detections) or any(r.get("hash_matches") for r in results)
