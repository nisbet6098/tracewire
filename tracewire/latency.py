"""Always-on latency monitor: how quickly your router, the routers beyond it and the internet answer. No Qt code here.

Every few seconds Tracewire sends one small ping (32 bytes) to each target and notes how long the answer took, or
that none came back. Comparing the targets in order shows where a slowdown starts: between this computer and
your router (often Wi-Fi), at a router further along your own network, or out on the internet (your provider).

How the verdict is read, in the same way network engineers read a traceroute:
- A problem counts only if it carries on to everything after it. Many routers answer pings slowly, or not at all,
  on purpose while passing real traffic normally; a slow router followed by a healthy internet is not a problem.
- The internet counts as slow or lossy only when every internet target is.
- Your own extra targets are shown and measured, but are left out of the verdict.
- Wi-Fi power saving: many laptops let the Wi-Fi radio doze between packets. Pings a few seconds apart then
  often wait 100-500 ms for it to wake, while busy traffic is unaffected. When the router is usually fast
  (a low middle value) but the average is high, on Wi-Fi, the verdict says so instead of blaming the link.

Latency alerts: LatencyAlarm turns a verdict that stays bad for a minute into an alert for the Alerts page.

History: each minute is summarised per target (minute_summaries) and saved by the monitor. history_view() turns
saved minutes back into graph lines and table rows for the longer ranges on the Latency page.
"""

import ipaddress
import re
import sys
import threading
import time
from collections import deque

from .netmap import run_command

IS_WINDOWS = sys.platform.startswith("win")

INTERVAL_SECONDS = 5          # how often every target is pinged
WINDOW_SECONDS = 600          # how much history the page and its graph keep (10 minutes)
VERDICT_SECONDS = 60          # the verdict looks at the last minute
MIN_VERDICT_SAMPLES = 6       # at least this many answers or misses before judging (30 seconds)
TIMEOUT_MS = 1000             # a reply slower than this counts as lost
MAX_CUSTOM = 8                # your own targets
MIN_LOST_PINGS = 2            # a single lost ping is noise (a blip, a busy moment); loss counts from two
POWERSAVE_MEDIAN_MS = 15      # the router's middle reply time at or under this, with a high average = power saving
POWERSAVE_MAX_LOST = 25       # more loss than this is not just dozing
ALERT_AFTER_SECONDS = 60      # a problem must last this long (on top of the verdict's minute) to become an alert
_WIFI_WORDS = ("wi-fi", "wifi", "wlan", "wireless", "802.11")

INTERNET_TARGETS = (
    ("1.1.1.1", "Internet - Cloudflare"),
    ("8.8.8.8", "Internet - Google"),
)

# Where a reply starts to count as slow or lossy, by kind of target: (average ms, lost %)
LIMITS = {
    "router": (50, 10),     # this computer to your own router: normally a few ms, more on Wi-Fi
    "hop": (80, 10),        # further routers on your own network
    "provider": (100, 10),  # your provider's first router
    "internet": (150, 5),   # well-known internet addresses
}

_REPLY = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", re.IGNORECASE)


# ---------------------------------------------------------------------------------------------
# Pinging

def parse_ping(text):
    """Milliseconds from one ping's output, or None if no reply came back.
    Windows: 'Reply from 1.1.1.1: bytes=32 time=12ms TTL=57' ('time<1ms' counts as 0.5 ms).
    A line without 'TTL=' (for example 'Destination host unreachable') is not a reply."""
    for line in text.splitlines():
        if "ttl=" not in line.lower():
            continue
        match = _REPLY.search(line)
        if not match:
            continue
        value = float(match.group(1).replace(",", "."))
        if "<" in line[match.start():match.end()]:
            value = min(value, 1.0) / 2
        return value
    return None


def ping(address, timeout_ms=TIMEOUT_MS, runner=None):
    """One ping. Returns milliseconds, or None if nothing came back in time."""
    runner = runner or run_command
    if IS_WINDOWS:
        output = runner(["ping", "-n", "1", "-w", str(timeout_ms), address], timeout=timeout_ms / 1000 + 3)
    else:
        output = runner(["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), address],
                        timeout=timeout_ms / 1000 + 3)
    return parse_ping(output or "")


def ping_all(addresses, timeout_ms=TIMEOUT_MS, runner=None):
    """Pings every address at the same time. Returns {address: ms or None}."""
    results = {}
    lock = threading.Lock()

    def work(address):
        value = ping(address, timeout_ms, runner)
        with lock:
            results[address] = value

    threads = [threading.Thread(target=work, args=(address,), daemon=True) for address in addresses]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout_ms / 1000 + 5)
    return {address: results.get(address) for address in addresses}


# ---------------------------------------------------------------------------------------------
# Targets

def valid_target(text):
    """Cleans up an address or name typed by you. Returns (address, problem); problem is '' when it is fine."""
    text = (text or "").strip()
    if not text:
        return "", "Type an address (such as 192.0.2.10) or a name (such as server.local)."
    try:
        return str(ipaddress.ip_address(text)), ""
    except ValueError:
        pass
    if len(text) > 253 or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?"
                                           r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*", text):
        return "", "That does not look like an address or a computer name."
    return text.lower(), ""


def build_targets(gateway, upstream, custom, gateway_name=""):
    """The targets in order from nearest to furthest, then your own.
    gateway: your router's address. upstream: the Network Map's routers beyond it ({"ip", "name", "isp"}).
    custom: your own [{"address", "label"}]. gateway_name: the name you gave your router on the Network Map.
    Hops use the names you gave them on the Network Map too. Returns [{"key", "address", "label", "kind"}]."""
    targets, seen = [], set()

    def add(address, label, kind):
        if address and address not in seen:
            seen.add(address)
            targets.append({"key": address, "address": address, "label": label, "kind": kind})

    if gateway:
        add(gateway, "Your router - %s" % gateway_name if gateway_name else "Your router", "router")
    for number, hop in enumerate(upstream or [], start=2):
        name = hop.get("nickname") or hop.get("name")
        if hop.get("isp"):
            add(hop["ip"], name or "Provider network (a guess)", "provider")
        else:
            add(hop["ip"], name or "Router %d" % number, "hop")
    for address, label in INTERNET_TARGETS:
        add(address, label, "internet")
    for entry in custom or []:
        add(entry.get("address", ""), entry.get("label") or entry.get("address", ""), "custom")
    return targets


# ---------------------------------------------------------------------------------------------
# Statistics

def is_wifi(interface_name):
    """True when the adapter's name says it is Wi-Fi (Windows names it "Wi-Fi" or "WiFi" by default)."""
    name = (interface_name or "").lower()
    return any(word in name for word in _WIFI_WORDS)


def ms_text(value):
    if value is None:
        return "No reply"
    if value < 1:
        return "<1 ms"
    return "%d ms" % round(value)


def summarise(samples, since, until=None):
    """samples: [(time, ms or None)]. Looks at those from `since` on (and before `until`, if given).
    Returns {"count", "replies", "lost_pct", "average", "median", "best", "worst", "jitter"}; times are None without
    replies. Jitter is the average change between one reply and the next. The median is the middle reply time:
    what a typical ping takes, unaffected by a few slow ones."""
    recent = [value for moment, value in samples if moment >= since and (until is None or moment < until)]
    replies = [value for value in recent if value is not None]
    result = {"count": len(recent), "replies": len(replies),
              "lost_pct": (100.0 * (len(recent) - len(replies)) / len(recent)) if recent else 0.0,
              "average": None, "median": None, "best": None, "worst": None, "jitter": None}
    if replies:
        result["average"] = sum(replies) / len(replies)
        ordered = sorted(replies)
        middle = len(ordered) // 2
        result["median"] = ordered[middle] if len(ordered) % 2 else (ordered[middle - 1] + ordered[middle]) / 2
        result["best"] = min(replies)
        result["worst"] = max(replies)
        if len(replies) >= 2:
            result["jitter"] = sum(abs(b - a) for a, b in zip(replies, replies[1:])) / (len(replies) - 1)
    return result


def trouble(summary, kind):
    """Why one target looks unhealthy, in words that follow "is" ("dropping 30% of pings"), or '' if it looks
    fine (or is too new to judge)."""
    if summary["count"] < MIN_VERDICT_SAMPLES:
        return ""
    slow_ms, lost_pct = LIMITS.get(kind, LIMITS["hop"])
    if summary["replies"] == 0:
        return "not answering at all"
    lost_count = summary["count"] - summary["replies"]
    if lost_count >= MIN_LOST_PINGS and summary["lost_pct"] >= lost_pct:
        return "dropping %d%% of pings" % round(summary["lost_pct"])
    if summary["average"] > slow_ms:
        return "slow (%s on average)" % ms_text(summary["average"])
    return ""


class LatencyTracker:
    """Keeps the recent results for each target and works out the verdict."""

    def __init__(self, window_seconds=WINDOW_SECONDS):
        self.window = window_seconds
        self.targets = []
        self.samples = {}   # key -> deque of (time, ms or None)

    def set_targets(self, targets):
        """Change the list of targets, keeping the results of any that stay."""
        self.targets = list(targets)
        keys = {target["key"] for target in self.targets}
        self.samples = {key: self.samples.get(key) or deque() for key in keys}

    def record(self, results, now=None):
        """results: {address: ms or None} from one round of pings."""
        now = time.time() if now is None else now
        for target in self.targets:
            if target["address"] in results:
                series = self.samples[target["key"]]
                series.append((now, results[target["address"]]))
                while series and series[0][0] < now - self.window:
                    series.popleft()

    def summary(self, key, seconds=None, now=None):
        now = time.time() if now is None else now
        return summarise(self.samples.get(key, ()), now - (seconds or self.window))

    def latest(self, key):
        series = self.samples.get(key)
        return series[-1] if series else None

    def rows(self, now=None):
        """One row per target for the page's table (RowTableModel rows)."""
        now = time.time() if now is None else now
        rows = []
        for position, target in enumerate(self.targets):
            summary = self.summary(target["key"], now=now)
            latest = self.latest(target["key"])
            minute = self.summary(target["key"], VERDICT_SECONDS, now)
            problem = trouble(minute, target["kind"])
            if latest is None:
                state, now_text = "waiting", "Waiting"
            else:
                now_text = ms_text(latest[1])
                state = "problem" if problem else ("missed" if latest[1] is None else "ok")
            cells = [
                target["label"], target["address"], now_text,
                ms_text(summary["average"]) if summary["replies"] else "-",
                ms_text(summary["best"]) if summary["replies"] else "-",
                ms_text(summary["worst"]) if summary["replies"] else "-",
                ms_text(summary["jitter"]) if summary["jitter"] is not None else "-",
                ("%d%%" % round(summary["lost_pct"])) if summary["count"] else "-",
            ]
            sort = [position, target["address"], latest[1] if latest and latest[1] is not None else 1e9,
                    summary["average"] or 1e9, summary["best"] or 1e9, summary["worst"] or 1e9,
                    summary["jitter"] or 0, summary["lost_pct"]]
            rows.append({"key": target["key"], "cells": cells, "sort": sort, "state": state,
                         "kind": target["kind"], "search": " ".join(cells).lower()})
        return rows

    def verdict(self, now=None, wifi=False):
        """(level, headline, detail). level: "waiting", "ok", "note", "warn" or "bad".
        "note" is Wi-Fi power saving: worth knowing, not a fault. wifi: this computer is on Wi-Fi."""
        now = time.time() if now is None else now
        chain = [target for target in self.targets if target["kind"] != "custom"]
        if not chain:
            return "waiting", "Getting ready", "Tracewire is working out what to measure."
        minutes = {t["key"]: self.summary(t["key"], VERDICT_SECONDS, now) for t in chain}
        if any(minutes[t["key"]]["count"] < MIN_VERDICT_SAMPLES for t in chain):
            return ("waiting", "Measuring...",
                    "The first verdict comes after about 30 seconds of pings. The numbers below fill in as they arrive.")

        # Layers from nearest to furthest; the internet targets form one layer that is bad only if all are.
        layers = [[t] for t in chain if t["kind"] != "internet"]
        internet = [t for t in chain if t["kind"] == "internet"]
        if internet:
            layers.append(internet)

        def layer_problem(layer):
            reasons = [trouble(minutes[t["key"]], t["kind"]) for t in layer]
            return reasons[0] if all(reasons) else ""

        problems = [layer_problem(layer) for layer in layers]
        # A router along the way that never answers, or loses far more than the hops after it, is only ignoring
        # pings (very common for providers' routers): real loss there would carry on to everything after it.
        ignoring = []
        for index in range(1, len(layers) - 1):
            if not problems[index] or layers[index][0]["kind"] == "internet":
                continue
            here = min(minutes[t["key"]]["lost_pct"] for t in layers[index])
            later = [minutes[t["key"]] for layer in layers[index + 1:] for t in layer]
            later_lost = min((m["lost_pct"] for m in later if m["count"]), default=100)
            if any(m["replies"] for m in later) and here > later_lost + 20:
                ignoring.append(layers[index][0]["label"])
                problems[index] = ""
        start = None
        for index, problem in enumerate(problems):
            if problem and all(problems[index:]):
                start = index
                break

        router = next((t for t in chain if t["kind"] == "router"), None)
        router_ms = minutes[router["key"]]["median"] if router else None

        # If your own router already shows most of the same loss or slowness as the layer being blamed, the problem
        # really starts at the router and everything after it inherits it (the usual way to read a traceroute).
        shared = False
        if start is not None and start > 0 and router is not None and layers[0][0] is router:
            router_minute = minutes[router["key"]]
            layer = [minutes[t["key"]] for t in layers[start]]
            layer_lost = min(m["lost_pct"] for m in layer)
            layer_avg = min((m["average"] for m in layer if m["average"] is not None), default=None)
            lost_shared = layer_lost > 0 and router_minute["lost_pct"] >= 0.5 * layer_lost
            slow_shared = ("slow" in problems[start] and layer_avg and router_minute["average"] is not None
                           and router_minute["average"] >= 0.5 * layer_avg)
            if lost_shared or slow_shared:
                start, shared = 0, True
                if not problems[0]:
                    problems[0] = ("dropping %d%% of pings, as much as everything after it"
                                   % round(router_minute["lost_pct"]) if lost_shared else
                                   "slow (%s on average), like everything after it" % ms_text(router_minute["average"]))
        best_internet = [minutes[t["key"]] for t in internet if minutes[t["key"]]["replies"]]
        internet_ms = min((s["average"] for s in best_internet), default=None)
        internet_lost = min((minutes[t["key"]]["lost_pct"] for t in internet), default=0)

        # Wi-Fi power saving: your own router looks slow, but it is usually quick, on Wi-Fi. Checked whether or not
        # the slowness carries on further, because this laptop's radio delays every ping, not only the router's.
        # A real problem further along (your provider, the internet) is still reported instead.
        if wifi and router is not None and layers[0][0] is router and problems[0] and start in (None, 0):
            router_minute = minutes[router["key"]]
            if (router_minute["median"] is not None and router_minute["median"] <= POWERSAVE_MEDIAN_MS
                    and router_minute["lost_pct"] < POWERSAVE_MAX_LOST):
                return ("note", "Wi-Fi power saving on this laptop",
                        "The link to your router is healthy (typically %s, best %s), but the Wi-Fi adapter dozes "
                        "between packets, so pings a few seconds apart sometimes wait to wake it (worst %s%s). Busy "
                        "traffic such as downloads, streaming and browsing is not affected. To reduce it: a newer Wi-Fi "
                        "driver from your laptop maker, Wireless Adapter Settings set to Maximum Performance, a DTIM "
                        "period of 1 on your access point, or a cable."
                        % (ms_text(router_minute["median"]), ms_text(router_minute["best"]),
                           ms_text(router_minute["worst"]),
                           ", %d%% lost" % round(router_minute["lost_pct"]) if router_minute["lost_pct"] else ""))

        if start is None:
            parts = []
            if router_ms is not None:
                parts.append("your router typically answers in %s" % ms_text(router_ms))
            if internet_ms is not None:
                parts.append("the internet in %s" % ms_text(internet_ms))
            detail = "Over the last minute " + " and ".join(parts) + "." if parts else ""
            quiet = [t["label"] for t, p in zip([l[0] for l in layers], problems) if p and t["kind"] != "internet"]
            quiet += [label for label in ignoring if label not in quiet]
            if quiet:
                detail += (" %s answers pings slowly or not at all, but everything after it is fine, so that is "
                           "only how it treats pings, not a problem." % " and ".join(quiet))
            return "ok", "Everything looks healthy", detail.strip()

        first = layers[start][0]
        reason = problems[start]
        worst_lost = max(minutes[t["key"]]["lost_pct"] for layer in layers[start:] for t in layer)
        level = "bad" if worst_lost >= 20 or "not answering" in reason else "warn"
        if first["kind"] == "router":
            return (level, "Problem between this computer and your router",
                    "Your router is %s over the last minute, and everything after it is affected too. This is "
                    "usually Wi-Fi signal or interference, a loose cable, or the router being very busy." % reason)
        if first["kind"] == "internet":
            local = "Your own network answers normally" if router_ms is not None else "Your network looks normal"
            return (level, "Internet slow or dropping, but your network is fine",
                    "%s, but the internet is %s (best target: %s, %d%% lost). The problem is most likely with "
                    "your internet provider, or the line itself."
                    % (local, reason, ms_text(internet_ms) if internet_ms is not None else "no replies",
                       round(internet_lost)))
        where = "your provider's network" if first["kind"] == "provider" else first["label"]
        return (level, "Problem starts at %s" % first["label"],
                "Your router is fine, but %s is %s, and everything after it is affected too. %s"
                % (where, reason, "This points to your internet provider." if first["kind"] == "provider"
                   else "Check that router (or the link to it): restarting it often helps."))

    def series(self, key):
        """[(time, ms or None)] for the graph."""
        return list(self.samples.get(key, ()))

    def minute_summaries(self, minute):
        """{address: summary} for one whole minute (minute = time // 60), for saving to history."""
        start = minute * 60
        return {target["address"]: summarise(self.samples.get(target["key"], ()), start, start + 60)
                for target in self.targets}


# ---------------------------------------------------------------------------------------------
# Longer ranges, from saved minutes

RANGES = (  # (key, button text, seconds)
    ("live", "10 minutes", WINDOW_SECONDS),
    ("hour", "1 hour", 3600),
    ("day", "24 hours", 86400),
    ("week", "7 days", 7 * 86400),
)
MAX_POINTS = 480   # points per line on a long range; minutes are grouped to stay under this


def history_view(targets, saved, start_minute, end_minute):
    """Turns saved minutes into what the page shows for a longer range.
    targets: the current targets. saved: rows from HistoryDB.latency_since.
    Returns ({key: [(time, typical ms or None)]}, {key: [times with lost pings]}, {key: range summary}, bucket minutes).
    Each point is the middle of the typical (median) times in its group of minutes; the line breaks where nothing
    was measured (Tracewire was closed or paused)."""
    span = max(1, end_minute - start_minute)
    bucket = max(1, -(-span // MAX_POINTS))  # minutes per point, rounded up
    by_address = {}
    for row in saved:
        by_address.setdefault(row["address"], []).append(row)

    series, losses, summaries = {}, {}, {}
    for target in targets:
        rows = by_address.get(target["address"], [])
        groups = {}
        for row in rows:
            groups.setdefault((row["minute"] - start_minute) // bucket, []).append(row)
        points, lost = [], []
        for index in sorted(groups):
            group = groups[index]
            moment = (start_minute + index * bucket + bucket / 2) * 60
            medians = sorted(r["median"] for r in group if r["median"] is not None)
            points.append((moment, medians[len(medians) // 2] if medians else None))
            if any(r["count"] > r["replies"] for r in group):
                lost.append(moment)
        series[target["key"]], losses[target["key"]] = points, lost

        count = sum(r["count"] for r in rows)
        replies = sum(r["replies"] for r in rows)
        answered = [r for r in rows if r["replies"]]
        medians = sorted(r["median"] for r in answered if r["median"] is not None)
        jitters = [r["jitter"] for r in answered if r["jitter"] is not None]
        summaries[target["key"]] = {
            "count": count, "replies": replies,
            "lost_pct": 100.0 * (count - replies) / count if count else 0.0,
            "average": sum(r["average"] * r["replies"] for r in answered) / replies if replies else None,
            "median": medians[len(medians) // 2] if medians else None,
            "best": min((r["best"] for r in answered), default=None),
            "worst": max((r["worst"] for r in answered), default=None),
            "jitter": sum(jitters) / len(jitters) if jitters else None,
        }
    return series, losses, summaries, bucket


def history_rows(targets, summaries, tracker):
    """Table rows for a longer range: the "Now" column stays live, the rest cover the range."""
    rows = []
    for position, target in enumerate(targets):
        summary = summaries.get(target["key"]) or summarise((), 0)
        latest = tracker.latest(target["key"])
        has = summary["replies"] > 0
        cells = [
            target["label"], target["address"], ms_text(latest[1]) if latest else "Waiting",
            ms_text(summary["average"]) if has else "-",
            ms_text(summary["best"]) if has else "-",
            ms_text(summary["worst"]) if has else "-",
            ms_text(summary["jitter"]) if summary["jitter"] is not None else "-",
            ("%.1f%%" % summary["lost_pct"] if summary["lost_pct"] < 10 else "%d%%" % round(summary["lost_pct"]))
            if summary["count"] else "-",
        ]
        sort = [position, target["address"], latest[1] if latest and latest[1] is not None else 1e9,
                summary["average"] or 1e9, summary["best"] or 1e9, summary["worst"] or 1e9,
                summary["jitter"] or 0, summary["lost_pct"]]
        state = "waiting" if latest is None else ("missed" if latest[1] is None else "ok")
        rows.append({"key": target["key"], "cells": cells, "sort": sort, "state": state, "kind": target["kind"],
                     "search": " ".join(cells).lower()})
    return rows


_WHERE = {"router": "your router", "hop": "a router on your network", "provider": "your provider's network",
          "internet": "the internet"}
_HEADLINE_KIND = (("between this computer and your router", "router"), ("Problem starts at", "hop"),
                  ("Internet slow", "internet"))


class LatencyAlarm:
    """Turns a verdict that stays bad into an alert for the Alerts page, and lets it go once things recover.

    The verdict already looks at a whole minute; the alarm then waits ALERT_AFTER_SECONDS more, so a short blip
    never becomes an alert. Wi-Fi power saving ("note") is never an alert."""

    def __init__(self, after_seconds=ALERT_AFTER_SECONDS):
        self.after = after_seconds
        self._since = None      # when the current problem started
        self._kind = None       # where it is: "router", "hop", "provider" or "internet"
        self.alert = None

    @staticmethod
    def kind_of(headline):
        if "provider" in headline.lower():
            return "provider"
        for words, kind in _HEADLINE_KIND:
            if words in headline:
                return kind
        return "hop"

    def update(self, verdict, now=None):
        """verdict: (level, headline, detail) from LatencyTracker.verdict. Returns {key: alert} (empty or one)."""
        now = time.time() if now is None else now
        level, headline, detail = verdict
        if level not in ("warn", "bad"):
            self._since, self._kind, self.alert = None, None, None
            return {}
        kind = self.kind_of(headline)
        if kind != self._kind:  # a different problem: start timing again
            self._since, self._kind, self.alert = now, kind, None
        if now - self._since < self.after:
            return {}
        key = ("latency", kind)
        self.alert = {
            "key": key,
            "severity": "Medium" if level == "bad" else "Low",
            "title": headline,
            "program": "Network",
            "detail": detail,
            "advice": "Open the Latency page to see which target the slowdown starts at and how long it has lasted. "
                      "Tracewire only measures; it does not change anything on your network.",
        }
        return {key: self.alert}
