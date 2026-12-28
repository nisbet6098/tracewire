"""Threat News: headlines from the NCSC first, then CISA, vendors and security news sites, with the items that
mention your software or an exploited CVE affecting this PC picked out. No Qt code in here.

Only each feed's own headline and short summary are kept (what the publisher puts in its RSS/Atom feed for
readers like this); the full story opens on the publisher's site in your browser. Feeds are read every hour or two.
"""

import email.utils
import html
import re
import sqlite3
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from .settings import data_folder
from .threatfeeds import FeedError, download

UK, GOV, VENDOR, PRESS = "UK (NCSC)", "Government", "Vendors", "News"
SOURCES = [   # in the order they are shown and ranked: UK first
    {"key": "ncsc_news", "name": "NCSC news", "group": UK, "every": 3600,
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml"},
    {"key": "ncsc_all", "name": "NCSC reports, guidance and blog", "group": UK, "every": 3600,
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"},
    {"key": "cisa_advisories", "name": "CISA alerts and advisories", "group": GOV, "every": 2 * 3600,
     "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml"},
    {"key": "cisa_news", "name": "CISA news", "group": GOV, "every": 4 * 3600,
     "url": "https://www.cisa.gov/news.xml"},
    {"key": "cisa_kev", "name": "CISA exploited-flaw additions (from the KEV list)", "group": GOV, "every": 0,
     "url": None},   # built on this PC from the KEV list the Vulnerabilities tab downloads: works even when cisa.gov
                     # turns feed readers away
    {"key": "msft_security", "name": "Microsoft Security Blog", "group": VENDOR, "every": 4 * 3600,
     "url": "https://www.microsoft.com/en-us/security/blog/feed/"},
    {"key": "chrome", "name": "Chrome Releases", "group": VENDOR, "every": 4 * 3600,
     "url": "https://chromereleases.googleblog.com/feeds/posts/default"},
    {"key": "bleeping", "name": "BleepingComputer", "group": PRESS, "every": 2 * 3600,
     "url": "https://www.bleepingcomputer.com/feed/"},
    {"key": "record", "name": "The Record", "group": PRESS, "every": 2 * 3600,
     "url": "https://therecord.media/feed"},
    {"key": "thn", "name": "The Hacker News", "group": PRESS, "every": 2 * 3600,
     "url": "https://feeds.feedburner.com/TheHackersNews"},
    {"key": "krebs", "name": "Krebs on Security", "group": PRESS, "every": 6 * 3600,
     "url": "https://krebsonsecurity.com/feed/"},
]
BY_KEY = {source["key"]: source for source in SOURCES}
KEV_LINK = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
GROUPS = (UK, GOV, VENDOR, PRESS)
KEEP_DAYS = 60
KEEP_ITEMS = 3000
SUMMARY_CHARS = 320
MIN_MANUAL_SECONDS = 300
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_ATOM = "{http://www.w3.org/2005/Atom}"

# Words that name software too loosely to pick out a story on their own (they need their vendor with them)
_LOOSE = {"edge", "office", "teams", "word", "access", "outlook", "excel", "chrome", "server", "media", "player",
          "studio", "reader", "update", "tools", "client", "drive", "photos", "mail", "store", "terminal", "python",
          "java", "zoom", "notepad"}
# Everyday words: a program name starting with one is only a keyword if its next word is distinctive
# ("Plex Media Server" -> "plex"; "Data Center Tools" -> nothing, or every "data breach" story would match)
_GENERIC = {"data", "center", "centre", "media", "cloud", "security", "secure", "network", "networks", "manager",
            "management", "system", "systems", "device", "devices", "home", "smart", "web", "online", "connect",
            "connection", "power", "audio", "video", "sound", "control", "remote", "print", "printer", "scan",
            "scanner", "camera", "display", "graphics", "game", "games", "gaming", "assistant", "hub", "link", "share",
            "sync", "backup", "file", "files", "photo", "photos", "music", "viewer", "editor", "creator", "utility",
            "utilities", "device", "battery", "storage", "disk", "cloud", "mobile", "phone", "wireless", "bluetooth",
            "wifi", "wi-fi", "personal", "professional", "business", "enterprise", "standard", "free", "pro", "plus",
            "lite", "express", "basic", "suite", "center", "platform", "engine", "core", "agent", "client", "server",
            "admin", "dashboard", "portal", "console", "monitor", "monitoring", "protection", "antivirus", "internet",
            "access", "account", "accounts", "identity", "keyboard", "mouse", "touchpad", "chat", "meeting", "meetings",
            "news", "weather", "maps", "calendar", "notes", "office", "work", "workspace", "studio", "player", "reader",
            "cyber", "threat", "threats", "protect", "protector", "defender", "defence", "defense", "guard", "shield",
            "safe", "safety", "total", "software", "development", "kit", "tool", "application", "program", "programs",
            "installer", "setup", "package", "bundle", "launcher", "helper", "service", "connector", "extension",
            "plugin", "addin", "add-in", "add-on", "printing", "help", "online", "live", "family", "parental", "vpn",
            "firewall", "privacy", "password", "passwords", "vault", "wallet", "bank", "banking", "health", "fitness",
            "learning", "education", "school", "study", "open", "easy", "quick", "fast", "super", "ultimate", "classic",
            "advanced", "essential", "essentials", "complete", "premium", "deluxe", "home", "edition"}
_NEVER = {"microsoft", "google", "windows", "runtime", "redistributable", "driver", "drivers", "update", "service",
          "services", "x64", "x86", "64-bit", "32-bit", "bit", "edition", "apps", "app", "for", "and", "the", "with",
          "visual", "framework", "desktop", "language", "pack", "support", "components", "component", "sdk",
          "library", "host", "helper", "plugin", "plug-in", "extension", "en-us", "en-gb", "inc", "corporation"}


# ---------------------------------------------------------------------------------------------
# Reading feeds

def clean_text(text, limit=SUMMARY_CHARS):
    """Feed HTML -> plain text: tags out, entities decoded, spaces tidied, cut to a sentence-sized summary."""
    text = html.unescape(_TAG_RE.sub(" ", html.unescape(str(text or ""))))
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\s*The post .{0,200}? appeared first on .{0,80}?\.?$", "", text)   # WordPress footer
    if limit and len(text) > limit:
        cut = text[:limit].rsplit(" ", 1)[0].rstrip(",;:-")
        text = cut + "..."
    return text


def parse_date(text):
    """RSS (RFC 822) or Atom (ISO 8601) date -> 'YYYY-MM-DD HH:MM' in UTC, or ''."""
    text = str(text or "").strip()
    if not text:
        return ""
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        when = None
    if when is None:
        try:
            when = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return ""
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc).replace(tzinfo=None)
    return when.strftime("%Y-%m-%d %H:%M")


def _text(element, *names):
    for name in names:
        found = element.find(name)
        if found is not None and (found.text or "").strip():
            return found.text.strip()
    return ""


def parse_feed(data, source_key):
    """An RSS 2.0 or Atom feed -> [item]. Documents that declare entities are refused (XML bomb protection)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if b"<!entity" in data.lower():
        raise FeedError("The feed declared XML entities, so it was not read.")   # no entity tricks (XML bombs)
    try:
        root = ET.fromstring(data)
    except ET.ParseError as problem:
        raise FeedError("The feed was not readable XML.") from problem
    items = []
    if root.tag == _ATOM + "feed":
        for entry in root.findall(_ATOM + "entry"):
            link = ""
            for candidate in entry.findall(_ATOM + "link"):
                if candidate.get("rel", "alternate") == "alternate" and candidate.get("href"):
                    link = candidate.get("href")
                    break
            items.append(_item(source_key, _text(entry, _ATOM + "title"), link,
                               _text(entry, _ATOM + "summary", _ATOM + "content"),
                               _text(entry, _ATOM + "published", _ATOM + "updated"), _text(entry, _ATOM + "id")))
    else:
        channel = root.find("channel")
        if channel is None:
            raise FeedError("The feed was not in RSS or Atom format.")
        for entry in channel.findall("item"):
            items.append(_item(source_key, _text(entry, "title"), _text(entry, "link"),
                               _text(entry, "description", "{http://purl.org/rss/1.0/modules/content/}encoded"),
                               _text(entry, "pubDate", "{http://purl.org/dc/elements/1.1/}date"),
                               _text(entry, "guid")))
    items = [item for item in items if item["title"] and item["link"].startswith(("https://", "http://"))]
    if not items and len(data) > 0:
        raise FeedError("The feed had no stories in it.")
    return items


def _item(source_key, title, link, summary, published, guid):
    title = clean_text(title, 300)
    summary = clean_text(summary)
    if summary.lower().startswith(title.lower()[:60]) and len(title) > 20:
        summary = summary[len(title):].lstrip(" .:-")
    found = []
    for cve in _CVE_RE.findall(title + " " + summary):
        if cve.upper() not in found:
            found.append(cve.upper())
    return {"id": (guid or link).strip()[:500], "source": source_key, "title": title, "link": link.strip(),
            "summary": summary, "published": parse_date(published), "cves": found[:20]}


def fetch(source_key, downloader=download):
    """A feed's bytes, asked for once under Tracewire's own name. If the site turns Tracewire away, that is the
    answer: the error is shown, and Tracewire never tries another name to get round a block."""
    return downloader(BY_KEY[source_key]["url"])


def kev_items(entries, today=None, days=KEEP_DAYS):
    """Stories built from the KEV list: one per day CISA added exploited flaws, like CISA's own
    "CISA adds N known exploited vulnerabilities to catalog" alerts."""
    today = today or datetime.now()
    cutoff = (today - timedelta(days=days)).strftime("%Y-%m-%d")
    by_day = {}
    for entry in entries:
        if entry.get("added", "") >= cutoff:
            by_day.setdefault(entry["added"], []).append(entry)
    items = []
    for day, added in sorted(by_day.items(), reverse=True):
        added.sort(key=lambda e: e["cve"])
        count = len(added)
        names = ["%s %s (%s)" % (e["vendor"], e["product"], e["cve"]) for e in added]
        ransomware = [e["cve"] for e in added if e.get("ransomware")]
        summary = "Added to CISA's Known Exploited Vulnerabilities catalog: %s.%s" % (
            "; ".join(names[:8]) + ("; and %d more" % (count - 8) if count > 8 else ""),
            " Used in ransomware attacks: %s." % ", ".join(ransomware) if ransomware else "")
        title = "CISA adds %s known exploited vulnerabilit%s to its catalog: %s" % (
            count if count > 1 else "one", "ies" if count > 1 else "y",
            ", ".join(sorted({"%s %s" % (e["vendor"], e["product"]) for e in added}))[:160])
        items.append({"id": "kev:%s" % day, "source": "cisa_kev", "title": title, "link": KEV_LINK,
                      "summary": clean_text(summary, 600), "published": "%s 12:00" % day,
                      "cves": [e["cve"] for e in added][:20]})
    return items


# ---------------------------------------------------------------------------------------------
# What a story means for this PC

def software_keywords(software):
    """{keyword: program name} for picking out stories about installed programs.
    'Google Chrome' -> 'google chrome'; 'WinRAR 7.01 (64-bit)' -> 'winrar'; 'Plex Media Server' -> 'plex'."""
    found = {}
    for item in software:
        name = item["name"]
        if re.search(r"redistributable|runtime|\bsdk\b|development kit|driver|language pack|update for|hotfix",
                     name, re.I):
            continue        # support libraries and drivers: not what a news story calls "your software"
        words = [w for w in re.split(r"[^A-Za-z0-9+#.-]+", name) if w]
        clean = [w.strip(".-").lower() for w in words if not re.fullmatch(r"[\d.()-]+|v\d[\d.]*", w)]
        clean = [w for w in clean if w and w not in _NEVER]
        if not clean:
            continue
        if clean[0] in _GENERIC and clean[0] not in _LOOSE:
            distinctive = [w for w in clean[1:] if w not in _GENERIC and w not in _LOOSE and len(w) >= 4]
            if not distinctive:
                continue      # "Data Center", "Media Player": nothing in the name picks out a story about it
            clean = distinctive
        first = clean[0]
        if len(first) < 4 or first in _LOOSE:
            # A loose word only counts beside its vendor: "Microsoft Edge", "Google Chrome", "Microsoft Office"
            vendor = words[0].lower() if words else ""
            if vendor in ("microsoft", "google", "mozilla", "adobe", "oracle", "apple") and vendor != first:
                found["%s %s" % (vendor, first)] = name
            continue
        found[first] = name
    return found


def relevance(item, keywords, kev_cves=(), pc_cves=()):
    """Why a story matters here: [(level, text)], level "bad" (an exploited flaw on this PC), "warn" (mentions
    your software or an exploited CVE) or "info"."""
    text = (" %s %s " % (item["title"], item["summary"])).lower()
    reasons = []
    pc = [c for c in item["cves"] if c in pc_cves]
    if pc:
        reasons.append(("bad", "About an exploited flaw that needs attention on this PC: %s" % ", ".join(pc)))
    exploited = [c for c in item["cves"] if c in kev_cves and c not in pc]
    if exploited:
        reasons.append(("warn", "Mentions actively exploited %s" % ", ".join(exploited[:4])))
    programs = []
    for keyword, program in keywords.items():
        if re.search(r"(?<![a-z0-9])%s(?![a-z0-9])" % re.escape(keyword), text) and program not in programs:
            programs.append(program)
    if programs:
        reasons.append(("warn", "Mentions software you have: %s" % ", ".join(programs[:4])))
    return reasons


# ---------------------------------------------------------------------------------------------
# Storage

class NewsStore:
    """news.db: the stories, whether you have read or starred them, and each feed's last update."""

    def __init__(self, path=None):
        self.path = path or (data_folder() / "news.db")
        self._lock = threading.Lock()
        self._conn = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(
                "CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, source TEXT, title TEXT, link TEXT, "
                "summary TEXT, published TEXT, cves TEXT, fetched TEXT, read INTEGER DEFAULT 0, "
                "starred INTEGER DEFAULT 0);"
                "CREATE INDEX IF NOT EXISTS items_published ON items (published);"
                "CREATE TABLE IF NOT EXISTS meta (source TEXT PRIMARY KEY, updated REAL, tried REAL, error TEXT, "
                "count INTEGER);")
            self._conn.commit()
        except (OSError, sqlite3.Error):
            self._conn = None

    def _run(self, sql, params=(), fetch=False, many=False):
        if self._conn is None:
            return [] if fetch else None
        with self._lock:
            try:
                cursor = self._conn.executemany(sql, params) if many else self._conn.execute(sql, params)
                rows = cursor.fetchall() if fetch else None
                self._conn.commit()
                return rows
            except sqlite3.Error:
                return [] if fetch else None

    def status(self, source):
        rows = self._run("SELECT updated, tried, error, count FROM meta WHERE source = ?", (source,), fetch=True)
        if not rows:
            return {"updated": 0.0, "tried": 0.0, "error": "", "count": 0}
        updated, tried, error, count = rows[0]
        return {"updated": updated or 0.0, "tried": tried or 0.0, "error": error or "", "count": count or 0}

    def due(self, source, now):
        status = self.status(source)
        every = BY_KEY[source]["every"]
        if status["error"] and status["tried"] > status["updated"]:
            return now - status["tried"] >= min(every, 1800)
        return now - status["updated"] >= every

    def can_update_now(self, source, now):
        return now - self.status(source)["tried"] >= MIN_MANUAL_SECONDS

    def update(self, source, now, fetcher=None, today=None):
        """Read one feed and keep its new stories. Returns (ok, message, new stories)."""
        status = self.status(source)
        try:
            items = parse_feed((fetcher or fetch)(source), source)
        except FeedError as problem:
            self._run("INSERT OR REPLACE INTO meta (source, updated, tried, error, count) VALUES (?, ?, ?, ?, ?)",
                      (source, status["updated"], now, str(problem), status["count"]))
            return False, str(problem), []
        stamp = (today or datetime.now()).strftime("%Y-%m-%d %H:%M")
        known = {row[0] for row in self._run("SELECT id FROM items WHERE source = ?", (source,), fetch=True)}
        new = [item for item in items if item["id"] not in known]
        first_time = not known and not status["updated"]
        # The first time a feed is read, its older stories count as already read: only the last 2 days stay new.
        recent = ((today or datetime.now()) - timedelta(days=2)).strftime("%Y-%m-%d %H:%M")
        self._run("INSERT OR IGNORE INTO items (id, source, title, link, summary, published, cves, fetched, read) "
                  "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  [(i["id"], source, i["title"], i["link"], i["summary"], i["published"] or stamp,
                    ",".join(i["cves"]), stamp, 1 if first_time and (i["published"] or stamp) < recent else 0)
                   for i in new], many=True)
        self._run("INSERT OR REPLACE INTO meta (source, updated, tried, error, count) VALUES (?, ?, ?, ?, ?)",
                  (source, now, now, "", len(items)))
        self.prune(today)
        return True, "%d stories, %d new" % (len(items), len(new)), [] if first_time else new

    def add_local(self, source, items, today=None):
        """Keep stories made on this PC (the KEV additions). A day's story is updated if CISA added more that day;
        whether you read or starred it stays. Stories more than 2 days old arrive already read."""
        today = today or datetime.now()
        recent = (today - timedelta(days=2)).strftime("%Y-%m-%d %H:%M")
        stamp = today.strftime("%Y-%m-%d %H:%M")
        self._run("INSERT INTO items (id, source, title, link, summary, published, cves, fetched, read) "
                  "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title = excluded.title, "
                  "summary = excluded.summary, cves = excluded.cves",
                  [(i["id"], source, i["title"], i["link"], i["summary"], i["published"], ",".join(i["cves"]), stamp,
                    1 if i["published"] < recent else 0) for i in items], many=True)
        now = today.timestamp()
        self._run("INSERT OR REPLACE INTO meta (source, updated, tried, error, count) VALUES (?, ?, ?, ?, ?)",
                  (source, now, now, "", len(items)))

    def prune(self, today=None):
        cutoff = ((today or datetime.now()) - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
        self._run("DELETE FROM items WHERE starred = 0 AND published < ?", (cutoff,))
        self._run("DELETE FROM items WHERE starred = 0 AND id NOT IN (SELECT id FROM items ORDER BY published DESC "
                  "LIMIT ?)", (KEEP_ITEMS,))

    def items(self, sources=None, limit=1500):
        sql = "SELECT id, source, title, link, summary, published, cves, read, starred FROM items"
        params = []
        if sources is not None:
            sources = list(sources)
            if not sources:
                return []
            sql += " WHERE source IN (%s)" % ",".join("?" * len(sources))
            params = sources
        sql += " ORDER BY published DESC LIMIT ?"
        rows = self._run(sql, params + [limit], fetch=True)
        return [{"id": r[0], "source": r[1], "title": r[2], "link": r[3], "summary": r[4], "published": r[5],
                 "cves": [c for c in (r[6] or "").split(",") if c], "read": bool(r[7]), "starred": bool(r[8])}
                for r in rows]

    def set_read(self, ids, read=True):
        ids = list(ids)
        for start in range(0, len(ids), 500):
            chunk = ids[start:start + 500]
            self._run("UPDATE items SET read = ? WHERE id IN (%s)" % ",".join("?" * len(chunk)),
                      [1 if read else 0] + chunk)

    def set_starred(self, item_id, starred):
        self._run("UPDATE items SET starred = ? WHERE id = ?", (1 if starred else 0, item_id))

    def unread(self, sources=None):
        return sum(1 for item in self.items(sources) if not item["read"])
