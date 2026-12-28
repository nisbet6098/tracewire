"""The Threat Center's Overview: one threat level, with the reasons for it in plain English, and a timeline of what
is new. No Qt code in here: the page (threat_overview_page.py) gathers the facts from the monitors and shows the result.

The threat level is deliberately simple, so you can always see why it says what it says:
- High: something is happening now: an active High security alert, a new High detection, an open High case
  that is not yet contained, or exploited Windows flaws used by ransomware listed after your last update.
- Elevated: something needs a look: new detections, open cases, exploited flaws that need attention on this PC,
  or active Medium security alerts.
- Low: nothing waiting for you.
Problems with the feeds never raise the level (they are about Tracewire, not a threat), but they are listed.
"""

from datetime import datetime, timedelta

HIGH, ELEVATED, LOW = "High", "Elevated", "Low"
LEVEL_TINT = {HIGH: "bad", ELEVATED: "warn", LOW: "ok"}
LEVEL_MEANING = {
    HIGH: "Something is happening now that needs your attention.",
    ELEVATED: "A few things are waiting for a look, but nothing points to an attack in progress.",
    LOW: "Nothing is waiting for you. Tracewire keeps watching.",
}


def _plural(count, word, plural=None):
    return "%d %s" % (count, word if count == 1 else (plural or word + "s"))


def threat_level(facts):
    """facts: {"new_detections": {"High": n, "Medium": n, "Low": n}, "investigating": n,
    "open_cases": [{"id", "title", "severity", "status"}], "security_alerts": {"High": n, "Medium": n},
    "vuln_needs": n, "windows_missing": n, "windows_ransomware": n, "feed_problems": [name, ...]}
    Returns (level, [(tint, reason)]), the reasons most serious first."""
    new = facts.get("new_detections", {})
    alerts = facts.get("security_alerts", {})
    cases = facts.get("open_cases", [])
    high, elevated, notes = [], [], []

    if alerts.get("High"):
        high.append("%s happening now (Alerts page)" % _plural(alerts["High"], "High security alert"))
    if new.get("High"):
        high.append("%s waiting for triage" % _plural(new["High"], "new High detection"))
    urgent_cases = [c for c in cases if c["severity"] == "High" and c["status"] == "open"]
    if urgent_cases:
        high.append("%s not yet contained: %s" % (_plural(len(urgent_cases), "High case"),
                                                   ", ".join("#%d %s" % (c["id"], c["title"]) for c in urgent_cases[:2])))
    if facts.get("windows_ransomware"):
        high.append("Windows is missing fixes for %s used by ransomware: run Windows Update"
                    % _plural(facts["windows_ransomware"], "exploited flaw"))

    other_new = new.get("Medium", 0) + new.get("Low", 0)
    if other_new:
        elevated.append("%s waiting for triage" % _plural(other_new, "new detection"))
    if facts.get("investigating"):
        elevated.append("%s marked Investigating" % _plural(facts["investigating"], "detection"))
    other_cases = [c for c in cases if c not in urgent_cases]
    if other_cases:
        contained = sum(1 for c in other_cases if c["status"] == "contained")
        elevated.append("%s%s" % (_plural(len(other_cases), "open case"),
                                  " (%d contained, waiting to be closed)" % contained if contained else ""))
    if alerts.get("Medium"):
        elevated.append("%s active" % _plural(alerts["Medium"], "Medium security alert"))
    needs = facts.get("vuln_needs", 0)
    if needs:
        missing = facts.get("windows_missing", 0)
        elevated.append("%s need%s attention on this PC%s" % (
            _plural(needs, "exploited flaw"), "s" if needs == 1 else "",
            " (%d in Windows: run Windows Update)" % missing if missing and not facts.get("windows_ransomware") else ""))

    for name in facts.get("feed_problems", []):
        notes.append("%s has a problem (Feeds)" % name)

    level = HIGH if high else ELEVATED if elevated else LOW
    reasons = [("bad", text) for text in high] + [("warn", text) for text in elevated] + [("muted", text) for text in notes]
    return level, reasons


def timeline(detections=(), cases=(), exploited=(), stories=(), now=None, days=7, limit=14):
    """What is new in the last few days, newest first: [(when "YYYY-MM-DD HH:MM", tint, text, tab)].
    detections: detection dicts; cases: case dicts ("created"); exploited: [(cve, added date, what)] that need
    attention here; stories: important news [(published, title, source name)]."""
    now = now or datetime.now()
    cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%d %H:%M")
    events = []
    for item in detections:
        when = str(item.get("first_seen", "")).replace("T", " ")[:16]
        if when >= cutoff:
            events.append((when, "bad" if item["severity"] == "High" else "warn",
                           "Detection: %s%s" % (item["title"], " (%s)" % item["program"] if item.get("program")
                                                not in (None, "", "-") else ""), "Detections"))
    for case in cases:
        when = str(case.get("created", ""))[:16]
        if when >= cutoff:
            events.append((when, "warn", "Case #%d opened: %s" % (case["id"], case["title"]), "Cases"))
    for cve, added, what in exploited:
        when = "%s 12:00" % added
        if when >= cutoff:
            events.append((when, "bad", "CISA listed %s as exploited (%s): it needs attention on this PC" % (cve, what),
                           "Vulnerabilities"))
    for published, title, source in stories:
        if published >= cutoff:
            events.append((published, "ok" if source.startswith("NCSC") else "warn", "%s: %s" % (source, title),
                           "Threat News"))
    events.sort(key=lambda event: event[0], reverse=True)
    return events[:limit]


def age_text(when, now=None):
    """'5 min ago', '3 h ago', '2 days ago' for a 'YYYY-MM-DD HH:MM[:SS]' time."""
    try:
        then = datetime.strptime(str(when).replace("T", " ")[:16], "%Y-%m-%d %H:%M")
    except ValueError:
        return ""
    seconds = ((now or datetime.now()) - then).total_seconds()
    if seconds < 3600:
        return "%d min ago" % max(0, seconds // 60)
    if seconds < 86400:
        return "%d h ago" % (seconds // 3600)
    return "%s ago" % _plural(int(seconds // 86400), "day")
