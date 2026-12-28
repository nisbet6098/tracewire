"""The Threat Center's Overview tab: the threat level and why, a card for each part of the Threat Center (click to go
there), what is new this week, and the newest critical CVEs and headlines. Read-only: it only gathers what the other
tabs already know (see threat_overview.py). Not to be confused with overview_page.py, the main Overview page."""

import html
import time
from datetime import datetime, timezone

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from . import detections as D
from . import threat_overview as O
from .theme import PALETTE

REFRESH_MS = 20 * 1000


def gather(detection_monitor, threat_monitor=None, alert_monitor=None, vuln_monitor=None, news_monitor=None):
    """Everything the Overview shows, from the monitors (no Qt). Returns a dict."""
    store = detection_monitor.store
    items = list(store.items.values())
    new = {"High": 0, "Medium": 0, "Low": 0}
    for item in items:
        if item["status"] == D.NEW:
            new[item["severity"]] = new.get(item["severity"], 0) + 1
    investigating = sum(1 for item in items if item["status"] == D.INVESTIGATING)
    cases = []
    for case_id, _title in detection_monitor.cases.open_cases():
        case = detection_monitor.cases.get(case_id)
        if case:
            cases.append(case)
    security = {"High": 0, "Medium": 0}
    if alert_monitor is not None:
        for alert in alert_monitor.engine.alerts.values():
            key = alert.get("key") or ()
            if alert.get("active") and key and key[0] in D.SECURITY_KINDS and alert["severity"] in security:
                security[alert["severity"]] += 1

    vuln = {"needs": 0, "windows_missing": 0, "windows_ransomware": 0, "older": 0, "exploited": [],
            "last_update": None, "windows": "Windows", "recent": [], "scanned": False}
    if vuln_monitor is not None:
        by_cve = {entry["cve"]: entry for entry in vuln_monitor.store.kev}
        for cve, applied in vuln_monitor.applies.items():
            entry = by_cve.get(cve, {})
            if applied.get("state") == "update":
                vuln["needs"] += 1
                what = "Windows" if applied["windows"] else ", ".join(s["name"] for s in applied["software"])
                vuln["exploited"].append((cve, entry.get("added", ""), what))
                if applied["windows"] and applied.get("after_update"):
                    vuln["windows_missing"] += 1
                    if entry.get("ransomware"):
                        vuln["windows_ransomware"] += 1
            elif applied["software"]:
                vuln["older"] += 1
        vuln["last_update"] = vuln_monitor.last_update
        vuln["windows"] = vuln_monitor.windows.get("name", "Windows")
        vuln["recent"] = vuln_monitor.store.recent()[:6]
        vuln["scanned"] = vuln_monitor.scanned
        vuln["kev_count"] = len(vuln_monitor.store.kev)

    feeds = {"indicators": 0, "ok": 0, "total": 0, "problems": [], "updated": 0.0, "dns_names": 0}
    if threat_monitor is not None:
        matcher = getattr(threat_monitor, "matcher", None)
        size = getattr(matcher, "size", 0) if matcher is not None else 0
        feeds["indicators"] = size() if callable(size) else int(size or 0)     # Matcher.size is a property
        try:
            rows = threat_monitor.feed_status()
        except Exception:
            rows = []
        for row in rows:
            if not row.get("enabled"):
                continue
            feeds["total"] += 1
            if row.get("error"):
                feeds["problems"].append(row["name"])
            else:
                feeds["ok"] += 1
            feeds["updated"] = max(feeds["updated"], row.get("updated") or 0.0)
        dns = getattr(threat_monitor, "dns", None)
        names = getattr(dns, "size", 0) if dns is not None else 0
        feeds["dns_names"] = names() if callable(names) else int(names or 0)
    if vuln_monitor is not None:
        for source in ("kev", "epss"):
            status = vuln_monitor.store.status(source)
            if status["error"] and status["tried"] >= status["updated"] and vuln_monitor.enabled:
                feeds["problems"].append({"kev": "CISA KEV list", "epss": "EPSS scores"}[source])

    news = {"unread": 0, "stories": [], "latest_uk": None}
    if news_monitor is not None:
        keywords, cves = news_monitor.keywords(), news_monitor.cve_sets()
        from . import news as N
        for item in news_monitor.store.items(news_monitor.active_sources(), limit=400):
            group = N.BY_KEY.get(item["source"], {}).get("group")
            reasons = news_monitor.reasons(item, keywords, cves)
            if group == N.UK or reasons:
                if not item["read"]:
                    news["unread"] += 1
                source = N.BY_KEY.get(item["source"], {}).get("name", item["source"])
                news["stories"].append((_local(item["published"]), item["title"], source))
                if group == N.UK and news["latest_uk"] is None:
                    news["latest_uk"] = item

    facts = {"new_detections": new, "investigating": investigating, "open_cases": cases, "security_alerts": security,
             "vuln_needs": vuln["needs"], "windows_missing": vuln["windows_missing"],
             "windows_ransomware": vuln["windows_ransomware"], "feed_problems": feeds["problems"]}
    level, reasons = O.threat_level(facts)
    newest = max(items, key=lambda item: item["first_seen"], default=None)
    events = O.timeline(items, cases, vuln["exploited"], news["stories"])
    return {"level": level, "reasons": reasons, "new": new, "investigating": investigating, "cases": cases,
            "newest_detection": newest, "vuln": vuln, "feeds": feeds, "news": news, "events": events}


def _local(published):
    """A story's time (saved in UTC) in local time, so the timeline is right in British Summer Time too."""
    try:
        when = datetime.strptime(published, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).astimezone()
    except (TypeError, ValueError):
        return published or ""
    return when.strftime("%Y-%m-%d %H:%M")


def _colour(tint):
    return PALETTE.get(tint, PALETTE["text"]) if tint != "muted" else PALETTE["muted"]


def level_html(data):
    tint = O.LEVEL_TINT[data["level"]]
    parts = ["<p style='margin:0;'><span style='font-size:20pt; font-weight:700; color:%s;'>Threat level: %s</span>"
             "&nbsp;&nbsp;<span style='color:%s;'>%s</span></p>" % (
                 _colour(tint), data["level"], PALETTE["muted"], html.escape(O.LEVEL_MEANING[data["level"]]))]
    for reason_tint, text in data["reasons"]:
        parts.append("<p style='margin:3px 0 0 0; color:%s;'>%s %s</p>" % (
            _colour(reason_tint), "&#9888;" if reason_tint == "bad" else "&#9679;" if reason_tint == "warn"
            else "&#8226;", html.escape(text)))
    return "".join(parts)


def card_texts(data, now=None):
    """{card: (big number or word, tint, [detail lines])} for the five cards."""
    now = now or datetime.now()
    new_total = sum(data["new"].values())
    newest = data["newest_detection"]
    detections = (str(new_total), "bad" if data["new"].get("High") else "warn" if new_total else "ok",
                  ["new, waiting for triage" if new_total else "nothing new to triage",
                   "%d investigating" % data["investigating"],
                   "Newest: %s (%s)" % (newest["title"], O.age_text(newest["first_seen"], now)) if newest else
                   "No detections yet"])
    open_cases = data["cases"]
    contained = sum(1 for case in open_cases if case["status"] == "contained")
    oldest = min(open_cases, key=lambda case: case["created"], default=None)
    cases = (str(len(open_cases)), "bad" if any(c["severity"] == "High" and c["status"] == "open" for c in open_cases)
             else "warn" if open_cases else "ok",
             ["open case%s" % ("" if len(open_cases) == 1 else "s"), "%d contained" % contained,
              "Oldest: #%d %s (%s)" % (oldest["id"], oldest["title"], O.age_text(oldest["created"], now)) if oldest
              else "No open cases"])
    vuln = data["vuln"]
    last = vuln["last_update"]
    if last:
        age = O.age_text(last["date"] + " 12:00", now)
        windows_line = "%s updated %s" % (vuln["windows"], age if "min" not in age and " h " not in age else "today")
    else:
        windows_line = "Last Windows update: %s" % ("reading..." if not vuln["scanned"] else "not known")
    vulns = (str(vuln["needs"]), "bad" if vuln["windows_ransomware"] else "warn" if vuln["needs"] else "ok",
             ["exploited flaw%s need%s attention" % ("" if vuln["needs"] == 1 else "s", "s" if vuln["needs"] == 1 else ""),
              windows_line, "%d older flaws fixed or likely fixed" % vuln["older"]])
    feeds = data["feeds"]
    feed_lines = ["%d of %d threat feeds working" % (feeds["ok"], feeds["total"]),
                  "Updated %s" % (datetime.fromtimestamp(feeds["updated"]).strftime("%d %b %H:%M") if feeds["updated"]
                                  else "not yet"),
                  "%d website names learned from DNS" % feeds["dns_names"]]
    feed_card = ("{:,}".format(feeds["indicators"]), "warn" if feeds["problems"] else "ok",
                 ["bad addresses, domains and hashes loaded"] + feed_lines)
    news = data["news"]
    uk = news["latest_uk"]
    news_card = (str(news["unread"]), "warn" if news["unread"] else "ok",
                 ["unread from the NCSC or about this PC",
                  "Latest NCSC: %s" % uk["title"] if uk else "No NCSC stories yet"])
    return {"Detections": detections, "Cases": cases, "Vulnerabilities": vulns, "Feeds": feed_card,
            "Threat News": news_card}


def events_html(data, now=None):
    if not data["events"]:
        return "<p style='color:%s;'>Nothing new in the last 7 days.</p>" % PALETTE["muted"]
    rows = []
    for when, tint, text, tab in data["events"]:
        rows.append("<tr><td style='color:%s; padding-right:10px; white-space:nowrap;' valign='top'>%s</td>"
                    "<td valign='top'><a style='color:%s; text-decoration:none;' href='tab:%s'>%s</a></td></tr>" % (
                        PALETTE["muted"], html.escape(O.age_text(when, now)), _colour(tint), html.escape(tab),
                        html.escape(text)))
    return "<table cellspacing='0' cellpadding='3'>%s</table>" % "".join(rows)


def intel_html(data):
    parts = []
    recent = data["vuln"]["recent"]
    parts.append("<p style='margin:0 0 4px 0; color:%s;'><b>Newest critical CVEs</b> (NVD, last 7 days)</p>"
                 % PALETTE["text"])
    if recent:
        for entry in recent:
            parts.append("<p style='margin:2px 0;'><a style='color:%s; text-decoration:none;' href='intel:%s'>%s</a>"
                         " &nbsp;<span style='color:%s;'>%s &middot; %s</span></p>" % (
                             PALETTE["accent"], entry["cve"], entry["cve"], PALETTE["muted"],
                             "%.1f" % entry["score"] if entry.get("score") is not None else "-",
                             html.escape(", ".join(entry.get("products", [])[:1]) or entry["description"][:60])))
    else:
        parts.append("<p style='color:%s;'>None yet.</p>" % PALETTE["muted"])
    parts.append("<p style='margin:12px 0 4px 0; color:%s;'><b>Latest headlines</b> (NCSC and about this PC)</p>"
                 % PALETTE["text"])
    stories = data["news"]["stories"][:6]
    if stories:
        for published, title, source in stories:
            parts.append("<p style='margin:2px 0;'><a style='color:%s; text-decoration:none;' href='tab:Threat News'>"
                         "%s</a> <span style='color:%s;'>&middot; %s</span></p>" % (
                             PALETTE["ok"] if source.startswith("NCSC") else PALETTE["warn"], html.escape(title),
                             PALETTE["muted"], html.escape(source)))
    else:
        parts.append("<p style='color:%s;'>None yet.</p>" % PALETTE["muted"])
    return "".join(parts)


class Card(QFrame):
    """One part of the Threat Center: a big number, a few lines, and a button to go there."""

    def __init__(self, title, go, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.title = QLabel(title)
        self.title.setObjectName("cardTitle")
        self.number = QLabel("-")
        self.lines = QLabel("")
        self.lines.setWordWrap(True)
        self.lines.setTextFormat(Qt.TextFormat.RichText)
        button = QPushButton("Open %s" % title)
        button.setObjectName("toggle")
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        button.clicked.connect(lambda: go(title))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)
        layout.addWidget(self.title)
        layout.addWidget(self.number)
        layout.addWidget(self.lines, 1)
        layout.addWidget(button, 0, Qt.AlignmentFlag.AlignLeft)

    def show_values(self, number, tint, lines):
        self.number.setText(number)
        self.number.setStyleSheet("font-size: 24pt; font-weight: 700; color: %s;" % _colour(tint))
        self.lines.setText("<span style='color:%s;'>%s</span><br>%s" % (
            PALETTE["text"], html.escape(lines[0]), "<br>".join(
                "<span style='color:%s;'>%s</span>" % (PALETTE["muted"], html.escape(line)) for line in lines[1:])))


class OverviewTab(QWidget):
    def __init__(self, detection_monitor, threat_monitor, alert_monitor, vuln_monitor=None, news_monitor=None,
                 go=None, look_up=None, parent=None):
        super().__init__(parent)
        self.monitors = (detection_monitor, threat_monitor, alert_monitor, vuln_monitor, news_monitor)
        self.go = go or (lambda name: None)
        self.look_up = look_up
        self.data = None
        self._last = 0.0

        self.level = QLabel("")
        self.level.setWordWrap(True)
        self.level.setTextFormat(Qt.TextFormat.RichText)
        level_card = QFrame()
        level_card.setObjectName("card")
        level_layout = QVBoxLayout(level_card)
        level_layout.setContentsMargins(16, 12, 16, 12)
        level_layout.addWidget(self.level)

        self.cards = {}
        grid = QGridLayout()
        grid.setSpacing(10)
        for position, name in enumerate(("Detections", "Cases", "Vulnerabilities", "Feeds", "Threat News")):
            card = Card(name, self.go)
            self.cards[name] = card
            grid.addWidget(card, 0, position)
            grid.setColumnStretch(position, 1)

        style = ("QTextBrowser { background: %(panel_alt)s; color: %(text)s; border: 1px solid %(line)s; "
                 "border-radius: 6px; padding: 6px; }" % PALETTE)
        self.events = QTextBrowser()
        self.events.setOpenLinks(False)
        self.events.anchorClicked.connect(self._link)
        self.events.setStyleSheet(style)
        self.intel = QTextBrowser()
        self.intel.setOpenLinks(False)
        self.intel.anchorClicked.connect(self._link)
        self.intel.setStyleSheet(style)
        lower = QHBoxLayout()
        lower.setSpacing(10)
        for title, widget, stretch in (("What's new (last 7 days)", self.events, 3),
                                       ("Watch list", self.intel, 2)):
            box = QVBoxLayout()
            label = QLabel(title)
            label.setObjectName("cardTitle")
            box.addWidget(label)
            box.addWidget(widget, 1)
            lower.addLayout(box, stretch)

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(level_card)
        layout.addLayout(grid)
        layout.addLayout(lower, 1)
        scroll = QScrollArea()
        scroll.setWidget(body)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(REFRESH_MS)
        for monitor in self.monitors:
            changed = getattr(monitor, "changed", None)
            if changed is not None:
                changed.connect(self._changed)

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()

    def _tick(self):
        if self.isVisible():
            self.refresh()

    def _changed(self):
        # Several monitors can change at once: refresh at most every 2 seconds while visible.
        if self.isVisible() and time.time() - self._last > 2:
            self.refresh()

    def refresh(self):
        self._last = time.time()
        try:
            self.data = gather(*self.monitors)
            self.level.setText(level_html(self.data))
            for name, (number, tint, lines) in card_texts(self.data).items():
                self.cards[name].show_values(number, tint, lines)
            self.events.setHtml(events_html(self.data))
            self.intel.setHtml(intel_html(self.data))
        except Exception as problem:   # never a silent blank page: say what went wrong
            import traceback
            traceback.print_exc()
            self.level.setText("<p style='color:%s;'><b>The Overview could not be drawn.</b> %s: %s. The other tabs "
                               "still work; the details are in the window Tracewire was started from.</p>" % (
                                   PALETTE["bad"], html.escape(type(problem).__name__), html.escape(str(problem))))

    def _link(self, url):
        text = url.toString()
        if text.startswith("tab:"):
            self.go(text[4:])
        elif text.startswith("intel:") and self.look_up is not None:
            self.look_up(text[6:])
