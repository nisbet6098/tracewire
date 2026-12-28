"""Threat feeds: free lists of known-bad internet addresses, kept up to date on this computer. No Qt code in here.

Tracewire checks every live connection against them. A match is a strong reason to look closer, not proof: shared
hosting (cloud servers) can be reused after criminals leave. Nothing is ever blocked.

The feeds (checked in November 2026):
- abuse.ch Feodo Tracker, "recommended" botnet C2 IP blocklist: command-and-control servers of botnets such as
  QakBot, Emotet and Dridex that are online now. Free for any use under CC0. abuse.ch generates it every 5 minutes;
  Tracewire fetches it every 30 minutes. abuse.ch's general terms speak of authenticated users, so if their server
  ever asks for one, a free abuse.ch Auth-Key can be added on the Threat Feeds page and is sent with each request.
- Spamhaus DROP (IPv4 and IPv6): whole network ranges controlled by criminals ("Don't Route Or Peer"). Free for any
  use; Spamhaus must be credited and the list's date and copyright kept with the data. Spamhaus asks for automatic
  downloads at most once an hour and says once a day is enough, so Tracewire fetches it once a day.
- abuse.ch ThreatFox (needs your free abuse.ch Auth-Key): indicators of compromise, such as malware command servers
  (IP:port), bad domains and URLs, each with its malware family and a confidence level. Queried with get_iocs for
  the last day every 3 hours (a 7-day query is large enough that ThreatFox cuts it off part-way); each reply is
  merged into the copy on this computer, which keeps a rolling 7 days. Free for non-commercial use under abuse.ch's fair-use terms; commercial use
  may need their paid subscription.
- abuse.ch URLhaus (needs the key too): URLs used to spread malware in the last 30 days. Fetched every 2 hours
  (abuse.ch asks for no more than every 5 minutes); only URLs not known to be offline are used. The same
  non-commercial terms apply. Many malware files sit on big shared platforms (GitHub, Discord, Dropbox, Google Drive),
  so hosts on those platforms are never matched, or every visit to them would be flagged.

Matching: addresses are matched against IP lists and ranges; names this computer looked up (from the DNS cache, see
dnscache.py) are matched against domains, including their subdomains. A lookup of a listed domain is reported even
when no connection to it is open, because the cache does not keep long.

Downloads are kept in the data folder (threatfeeds\\), so feeds work straight away after a restart and are not
downloaded again before they are due.
"""

import bisect
import csv
import gzip
import http.client
import io
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

from . import APP_NAME, __version__
from .settings import data_folder

FEEDS = {
    "feodo": {
        "name": "abuse.ch Feodo Tracker",
        "what": "Botnet command servers (QakBot, Emotet, Dridex and similar) that are online now",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
        "every_hours": 0.5,
        "kind": "feodo",
        "credit": "Botnet C2 data from abuse.ch Feodo Tracker (feodotracker.abuse.ch), CC0.",
        "abusech": True,
        "min_manual_seconds": 300,   # abuse.ch regenerates it every 5 minutes
    },
    "drop_v4": {
        "name": "Spamhaus DROP (IPv4)",
        "what": "Network ranges run by criminals: Spamhaus advises dropping all traffic to and from them",
        "url": "https://www.spamhaus.org/drop/drop_v4.json",
        "every_hours": 24,
        "kind": "drop",
        "credit": "Spamhaus DROP list, The Spamhaus Project (spamhaus.org/drop).",
        "abusech": False,
    },
    "drop_v6": {
        "name": "Spamhaus DROP (IPv6)",
        "what": "The same, for IPv6 network ranges",
        "url": "https://www.spamhaus.org/drop/drop_v6.json",
        "every_hours": 24,
        "kind": "drop",
        "credit": "Spamhaus DROPv6 list, The Spamhaus Project (spamhaus.org/drop).",
        "abusech": False,
    },
    "threatfox": {
        "name": "abuse.ch ThreatFox",
        "what": "Indicators of compromise from the last 7 days: malware servers (IP:port), bad domains and URLs. "
                "Needs your abuse.ch key; free for non-commercial use",
        "url": "https://threatfox-api.abuse.ch/api/v1/",
        "body": {"query": "get_iocs", "days": 1},
        "merge_days": 7,   # keep a rolling 7 days on this computer
        "every_hours": 3,
        "kind": "threatfox",
        "credit": "Indicators from abuse.ch ThreatFox (threatfox.abuse.ch), free for non-commercial use.",
        "abusech": True,
        "needs_key": True,
        "min_manual_seconds": 600,
    },
    "urlhaus": {
        "name": "abuse.ch URLhaus",
        "what": "Sites used to spread malware in the last 30 days (big shared platforms are left out). Needs your "
                "abuse.ch key; free for non-commercial use",
        "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
        "key_in_url": True,
        "every_hours": 2,
        "kind": "urlhaus",
        "credit": "Malware URL data from abuse.ch URLhaus (urlhaus.abuse.ch), free for non-commercial use.",
        "abusech": True,
        "needs_key": True,
        "min_manual_seconds": 600,
    },
}
NEEDS_KEY = "Needs your free abuse.ch Auth-Key (see below)."

# Big shared platforms that host files for everyone: a URLhaus entry there says nothing about the platform itself.
SHARED_HOSTS = (
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "discord.com", "discordapp.com",
    "discordapp.net", "dropbox.com", "dropboxusercontent.com", "google.com", "googleusercontent.com",
    "googleapis.com", "gstatic.com", "microsoft.com", "live.com", "sharepoint.com", "onedrive.com", "1drv.ms",
    "windows.net", "amazonaws.com", "cloudfront.net", "azureedge.net", "cloudflare.com", "pages.dev", "workers.dev",
    "mediafire.com", "mega.nz", "telegram.org", "t.me", "pastebin.com", "transfer.sh", "apple.com", "icloud.com",
    "wetransfer.com", "box.com", "yandex.ru", "yandex.net", "ipfs.io", "sourceforge.net", "bit.ly", "tinyurl.com",
)


def is_shared_host(host):
    host = host.lower().rstrip(".")
    return any(host == shared or host.endswith("." + shared) for shared in SHARED_HOSTS)
RETRY_SECONDS = 3600          # after a failed download, wait this long before trying again automatically
MIN_MANUAL_SECONDS = 3600     # "Update now" fetches a feed at most this often, unless the feed says otherwise
                              # (Spamhaus asks for an hour; Feodo Tracker allows 5 minutes)
TIMEOUT = 25
MAX_BYTES = 20 * 1024 * 1024  # a feed larger than this is not what we expect


class FeedError(Exception):
    pass


# ---------------------------------------------------------------------------------------------
# Downloading

def _said(raw):
    """A short, readable version of what a server said when it refused a request."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
    try:
        reply = json.loads(text)
        if isinstance(reply, dict):
            text = str(reply.get("query_status") or reply.get("message") or reply.get("error") or text)
    except ValueError:
        pass
    text = " ".join(re.sub(r"<[^>]+>", " ", text).split())
    return text[:160]


def _refused(code, raw, abusech, key_sent):
    said = _said(raw)
    if code in (401, 403) and abusech:
        if key_sent:
            return FeedError("abuse.ch did not accept the key (HTTP %d%s). Check it is the newest one on your "
                             "auth.abuse.ch profile; generating a new key cancels the old one."
                             % (code, ": %s" % said if said else ""))
        return FeedError("abuse.ch asked for an Auth-Key (HTTP %d). Add your free key on the Feeds tab." % code)
    if code == 429:
        return FeedError("The feed asked Tracewire to slow down (HTTP 429); it will try again later.")
    if code == 403:
        return FeedError("The site turned Tracewire away (HTTP 403: it blocks automated readers).")
    return FeedError("The feed's server answered with an error (HTTP %d%s)." % (code, ": %s" % said if said else ""))


def _exact_request(method, url, headers, data, timeout):
    """(status, body) using http.client, which sends header names exactly as written. Python's urllib rewrites
    'Auth-Key' as 'Auth-key', which abuse.ch's ThreatFox does not accept."""
    parts = urllib.parse.urlsplit(url)
    connection_class = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parts.hostname, parts.port, timeout=timeout)
    try:
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        connection.putrequest(method, path, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("Accept-Encoding", "gzip")  # several times smaller, so quicker and less likely cut off
        if data is not None:
            connection.putheader("Content-Length", str(len(data)))
        connection.endheaders(data)
        response = connection.getresponse()
        body = response.read(MAX_BYTES + 1)
        if (response.getheader("Content-Encoding") or "").lower() == "gzip":
            try:
                body = gzip.decompress(body)
            except (OSError, EOFError) as problem:
                raise FeedError("The feed's compressed reply was damaged: %s." % problem) from problem
        return response.status, body
    finally:
        connection.close()


def download(url, auth_key="", abusech=False, timeout=TIMEOUT, body=None, key_header=True, user_agent=""):
    """The feed's bytes. body: a JSON body to POST (ThreatFox). user_agent: how Tracewire names itself (the default
    says what it is). Raises FeedError with a plain-English reason."""
    headers = {"User-Agent": user_agent or "%s/%s (home network monitor)" % (APP_NAME, __version__),
               "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, application/json;q=0.9, "
                         "*/*;q=0.8"}
    key_sent = bool(abusech and auth_key.strip())
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    try:
        if abusech and auth_key and key_header:
            headers["Auth-Key"] = auth_key.strip()
            method = "POST" if data is not None else "GET"
            try:
                status, reply = _exact_request(method, url, headers, data, timeout)
            except http.client.IncompleteRead:
                status, reply = _exact_request(method, url, headers, data, timeout)  # one more try
            data = reply
            if status != 200:
                raise _refused(status, data[:600], abusech, key_sent)
        else:
            request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(MAX_BYTES + 1)
    except FeedError:
        raise
    except urllib.error.HTTPError as problem:
        try:
            raw = problem.read(600)
        except Exception:
            raw = b""
        raise _refused(problem.code, raw, abusech, key_sent) from problem
    except urllib.error.URLError as problem:
        raise FeedError("The feed could not be reached: %s." % problem.reason) from problem
    except http.client.IncompleteRead as problem:
        raise FeedError("The download was cut off part-way (twice); it will be tried again later.") from problem
    except (OSError, http.client.HTTPException) as problem:
        raise FeedError("The feed could not be downloaded: %s." % problem) from problem
    if len(data) > MAX_BYTES:
        raise FeedError("The feed was unexpectedly large, so it was not used.")
    return data


def fetch_feed(feed_key, auth_key=""):
    """Download one feed the way it wants: key in a header or in the URL, GET or POST."""
    feed = FEEDS[feed_key]
    url = feed["url"]
    if feed.get("key_in_url"):
        url = url.replace("{key}", urllib.parse.quote(auth_key.strip(), safe=""))
    return download(url, auth_key, feed["abusech"], body=feed.get("body"), key_header=not feed.get("key_in_url"))


# ---------------------------------------------------------------------------------------------
# Reading the formats

def parse_feodo(data):
    """Feodo Tracker JSON (a list of entries) -> [{"address", "port", "malware", ...}]."""
    try:
        items = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as problem:
        raise FeedError("The Feodo Tracker list could not be read: %s." % problem) from problem
    if isinstance(items, dict):  # be forgiving if it ever arrives wrapped
        items = items.get("data") or items.get("entries") or []
    if not isinstance(items, list):
        raise FeedError("The Feodo Tracker list was not in the expected format.")
    entries = []
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            address = str(ipaddress.ip_address(str(item.get("ip_address", "")).strip()))
        except ValueError:
            continue
        entries.append({
            "address": address,
            "port": item.get("port"),
            "malware": str(item.get("malware") or "unknown malware"),
            "status": str(item.get("status") or ""),
            "first_seen": str(item.get("first_seen") or ""),
            "last_online": str(item.get("last_online") or ""),
            "country": str(item.get("country") or ""),
            "as_name": str(item.get("as_name") or ""),
        })
    return entries


def parse_drop(data):
    """Spamhaus DROP NDJSON -> ([{"cidr", "sblid", "rir"}], {"timestamp", "copyright", "records"})."""
    entries, meta = [], {}
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as problem:
        raise FeedError("The Spamhaus list could not be read: %s." % problem) from problem
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        if item.get("type") == "metadata":
            meta = {"timestamp": item.get("timestamp"), "copyright": str(item.get("copyright") or ""),
                    "records": item.get("records")}
            continue
        if item.get("type"):
            continue
        try:
            network = ipaddress.ip_network(str(item.get("cidr", "")).strip(), strict=False)
        except ValueError:
            continue
        entries.append({"cidr": str(network), "sblid": str(item.get("sblid") or ""), "rir": str(item.get("rir") or "")})
    if not entries:
        raise FeedError("The Spamhaus list was empty or not in the expected format.")
    return entries, meta


def host_of(url):
    """The host part of a URL, lower case, or ''."""
    try:
        return (urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def parse_threatfox(data):
    """ThreatFox get_iocs JSON -> [{"type": "ip"|"domain"|"url"|"hash", "value", "port", "malware", "threat",
    "confidence", "first_seen", "reference"}]."""
    try:
        reply = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as problem:
        raise FeedError("The ThreatFox reply could not be read: %s." % problem) from problem
    status = reply.get("query_status") if isinstance(reply, dict) else None
    if status == "no_result":
        return []
    if status != "ok":
        if status and "auth" in str(status).lower():
            raise FeedError("ThreatFox did not accept the Auth-Key (%s). Check the key on the Feeds tab." % status)
        raise FeedError("ThreatFox answered '%s' instead of a list." % (status or "something unexpected"))
    entries = []
    for item in reply.get("data") or []:
        if not isinstance(item, dict):
            continue
        ioc, kind = str(item.get("ioc") or "").strip(), str(item.get("ioc_type") or "")
        entry = {"malware": str(item.get("malware_printable") or item.get("malware") or "unknown malware"),
                 "threat": str(item.get("threat_type_desc") or item.get("threat_type") or "malicious"),
                 "confidence": item.get("confidence_level"), "first_seen": str(item.get("first_seen") or ""),
                 "reference": str(item.get("reference") or ""), "port": None}
        if kind == "ip:port":
            address, _, port = ioc.rpartition(":")
            address = address.strip("[]")
            if not _is_address(address):
                continue
            entry.update(type="ip", value=str(ipaddress.ip_address(address)), port=port)
        elif kind == "domain":
            entry.update(type="domain", value=ioc.lower().rstrip("."))
        elif kind == "url":
            host = host_of(ioc)
            if not host or is_shared_host(host):
                continue
            entry.update(type="ip" if _is_address(host) else "domain", value=host, url=ioc)
        elif kind.endswith("hash"):
            entry.update(type="hash", value=ioc.lower())
        else:
            continue
        entries.append(entry)
    return entries


URLHAUS_COLUMNS = ["id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link",
                   "reporter"]


def parse_urlhaus(data):
    """URLhaus recent.csv (or a zip holding it) -> [{"type": "ip"|"domain", "value", "url", "status", "threat",
    "tags", "date"}]. URLs known to be offline are left out."""
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                data = archive.read(archive.namelist()[0])
        except (zipfile.BadZipFile, IndexError, KeyError) as problem:
            raise FeedError("The URLhaus download could not be unpacked: %s." % problem) from problem
    try:
        text = data.decode("utf-8", "replace")
    except AttributeError as problem:
        raise FeedError("The URLhaus download could not be read.") from problem
    if text.lstrip().startswith("<"):
        raise FeedError("URLhaus sent a web page instead of the list (check the Auth-Key).")
    columns = URLHAUS_COLUMNS
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            header = line.lstrip("# ").strip()
            if header.startswith("id,") and "url" in header:
                columns = [name.strip() for name in header.split(",")]
            continue
        if line.strip():
            lines.append(line)
    index = {name: position for position, name in enumerate(columns)}
    if "url" not in index:
        raise FeedError("The URLhaus list was not in the expected format.")
    entries = []
    for row in csv.reader(lines):
        if len(row) <= index["url"]:
            continue
        url = row[index["url"]].strip()
        status = row[index["url_status"]].strip().lower() if "url_status" in index and len(row) > index["url_status"] else ""
        if status == "offline":
            continue
        host = host_of(url)
        if not host or is_shared_host(host):
            continue
        get = lambda name: row[index[name]].strip() if name in index and len(row) > index[name] else ""
        entries.append({"type": "ip" if _is_address(host) else "domain", "value": host, "url": url,
                        "status": status, "threat": get("threat") or "malware_download", "tags": get("tags"),
                        "date": get("dateadded")})
    if not entries and lines:
        raise FeedError("The URLhaus list had no usable entries.")
    return entries


def _when_seen(text):
    """ThreatFox's '2026-11-24 10:00:00 UTC' as a timestamp, or None."""
    from datetime import datetime, timezone
    try:
        return datetime.strptime(str(text)[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def merge_threatfox(old, new, keep_days, now=None):
    """Merges a new ThreatFox reply into the saved one, dropping indicators first seen more than keep_days ago.
    Both are raw get_iocs replies; the result is one too (so parse_threatfox reads it as usual)."""
    now = time.time() if now is None else now
    parse_threatfox(new)  # raises FeedError if the new reply is not usable
    items = {}
    for raw in (old, new):
        try:
            reply = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError):
            continue
        data = reply.get("data") if isinstance(reply, dict) else None
        for item in data if isinstance(data, list) else []:
            if isinstance(item, dict) and item.get("ioc"):
                items[(str(item.get("ioc_type")), str(item.get("ioc")))] = item  # newer replies win
    cutoff = now - keep_days * 86400
    kept = [item for item in items.values() if (_when_seen(item.get("first_seen")) or now) >= cutoff]
    return json.dumps({"query_status": "ok", "data": kept}).encode("utf-8")


def parse(feed_key, data):
    """(entries, meta) for any feed."""
    kind = FEEDS[feed_key]["kind"]
    if kind == "feodo":
        return parse_feodo(data), {}
    if kind == "threatfox":
        return parse_threatfox(data), {}
    if kind == "urlhaus":
        return parse_urlhaus(data), {}
    return parse_drop(data)


# ---------------------------------------------------------------------------------------------
# Matching

class Matcher:
    """Answers "is this address on a feed?" quickly: exact addresses in a dict, ranges by binary search."""

    def __init__(self):
        self.exact = {}               # address -> [match]
        self.domains = {}             # domain -> [match]
        self.hashes = {}              # file hash -> [match] (kept for file checks in a later step)
        self._starts = {4: [], 6: []}
        self._ranges = {4: [], 6: []}  # (start, end, match), sorted by start

    def add_feed(self, feed_key, entries):
        feed = FEEDS[feed_key]
        if feed["kind"] == "feodo":
            for entry in entries:
                self.exact.setdefault(entry["address"], []).append({
                    "feed": feed_key, "source": feed["name"], "kind": "feodo",
                    "label": "%s botnet command server" % entry["malware"],
                    "detail": entry})
        elif feed["kind"] == "threatfox":
            for entry in entries:
                confidence = entry.get("confidence")
                label = "%s %s%s" % (entry["malware"], entry["threat"],
                                     " (confidence %s%%)" % confidence if confidence is not None else "")
                match = {"feed": feed_key, "source": feed["name"], "kind": "threatfox", "label": label,
                         "detail": entry}
                table = {"ip": self.exact, "domain": self.domains, "hash": self.hashes}[entry["type"]]
                table.setdefault(entry["value"], []).append(match)
        elif feed["kind"] == "urlhaus":
            seen = set()
            for entry in entries:
                if entry["value"] in seen:  # one match per host is enough, however many URLs it has
                    continue
                seen.add(entry["value"])
                match = {"feed": feed_key, "source": feed["name"], "kind": "urlhaus",
                         "label": "site spreading malware (%s)" % (entry["tags"] or entry["threat"]).replace(",", ", "),
                         "detail": entry}
                (self.exact if entry["type"] == "ip" else self.domains).setdefault(entry["value"], []).append(match)
        else:
            for entry in entries:
                network = ipaddress.ip_network(entry["cidr"], strict=False)
                self._ranges[network.version].append((int(network.network_address), int(network.broadcast_address), {
                    "feed": feed_key, "source": feed["name"], "kind": "drop",
                    "label": "network %s on the Spamhaus DROP list (%s)" % (entry["cidr"], entry["sblid"]),
                    "detail": entry}))

    def finish(self):
        for version in (4, 6):
            self._ranges[version].sort(key=lambda item: item[0])
            self._starts[version] = [item[0] for item in self._ranges[version]]

    def lookup(self, address):
        """[match] for one address (empty if it is on no feed, or is not an address)."""
        try:
            ip = ipaddress.ip_address(str(address).split("%")[0])
        except ValueError:
            return []
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        found = list(self.exact.get(str(ip), []))
        starts, ranges, value = self._starts[ip.version], self._ranges[ip.version], int(ip)
        position = bisect.bisect_right(starts, value) - 1
        # ranges on the DROP list do not overlap, but check a few back in case two feeds do
        for index in range(position, max(-1, position - 4), -1):
            start, end, match = ranges[index]
            if start <= value <= end:
                found.append(match)
        return found

    def lookup_domain(self, name):
        """[match] for a name: listed itself, or a subdomain of a listed domain (x.bad.example under bad.example)."""
        name = str(name).lower().rstrip(".")
        found = []
        parts = name.split(".")
        for start in range(0, max(1, len(parts) - 1)):
            found.extend(self.domains.get(".".join(parts[start:]), []))
        return found

    @property
    def size(self):
        return len(self.exact) + len(self.domains) + len(self._ranges[4]) + len(self._ranges[6])


# ---------------------------------------------------------------------------------------------
# Keeping feeds on disk and up to date

class FeedStore:
    """Feed files and their state (when fetched, how many entries, any error) in the data folder."""

    def __init__(self, folder=None):
        self.folder = Path(folder or (data_folder() / "threatfeeds"))
        self.state = {}
        self.parsed = {}   # feed -> (entries, meta)
        try:
            self.state = json.loads((self.folder / "state.json").read_text(encoding="utf-8"))
            if not isinstance(self.state, dict):
                self.state = {}
        except (OSError, ValueError):
            self.state = {}
        for key in FEEDS:
            path = self.folder / ("%s.json" % key)
            try:
                self.parsed[key] = parse(key, path.read_bytes())
            except (OSError, FeedError):
                pass

    def _save_state(self):
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            temporary = self.folder / "state.tmp"
            temporary.write_text(json.dumps(self.state, indent=1), encoding="utf-8")
            temporary.replace(self.folder / "state.json")
        except OSError:
            pass

    def entry(self, key):
        return self.state.setdefault(key, {})

    def due(self, key, now=None):
        """True when this feed should be downloaded now."""
        now = time.time() if now is None else now
        info = self.state.get(key, {})
        if info.get("error") and now - info.get("tried", 0) < RETRY_SECONDS:
            return False
        fetched = info.get("fetched", 0)
        return now - fetched >= FEEDS[key]["every_hours"] * 3600 or key not in self.parsed

    def can_update_now(self, key, now=None):
        """True if "Update now" may fetch this feed (Spamhaus at most hourly, Feodo Tracker every 5 minutes)."""
        now = time.time() if now is None else now
        limit = FEEDS[key].get("min_manual_seconds", MIN_MANUAL_SECONDS)
        return now - self.state.get(key, {}).get("tried", 0) >= limit

    def update(self, key, auth_key="", fetch=None, now=None):
        """Download, check and save one feed. Returns (ok, message). fetch(feed_key, auth_key) for tests."""
        now = time.time() if now is None else now
        feed = FEEDS[key]
        info = self.entry(key)
        if feed.get("needs_key") and not auth_key.strip():
            info["error"] = NEEDS_KEY
            self._save_state()
            return False, NEEDS_KEY
        info["tried"] = now
        try:
            data = (fetch or fetch_feed)(key, auth_key)
            if feed.get("merge_days"):
                try:
                    old = (self.folder / ("%s.json" % key)).read_bytes()
                except OSError:
                    old = b""
                data = merge_threatfox(old, data, feed["merge_days"], now)
            entries, meta = parse(key, data)
        except FeedError as problem:
            info["error"] = str(problem)
            self._save_state()
            return False, str(problem)
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            temporary = self.folder / ("%s.tmp" % key)
            temporary.write_bytes(data)
            temporary.replace(self.folder / ("%s.json" % key))
        except OSError as problem:
            info["error"] = "Downloaded, but could not be saved: %s" % problem
            self._save_state()
            return False, info["error"]
        self.parsed[key] = (entries, meta)
        info.update(fetched=now, error="", count=len(entries), meta=meta)
        self._save_state()
        return True, "%d entries" % len(entries)

    def matcher(self, enabled):
        """A Matcher from the feeds that are switched on."""
        matcher = Matcher()
        for key, (entries, _meta) in self.parsed.items():
            if enabled.get(key, True):
                matcher.add_feed(key, entries)
        matcher.finish()
        return matcher


# ---------------------------------------------------------------------------------------------
# Turning matches into alerts

ADVICE = ("Tracewire has not blocked anything. Use Investigate to see where the program runs from and what started "
          "it. If you do not recognise it, disconnect this computer from the network and run a full antivirus scan. "
          "A match is a strong reason to look, not proof: a cloud or shared-hosting address can be reused after "
          "criminals have left it.")


def _shown(address, names):
    return names.label(address) if names is not None else address


_TITLES = {"feodo": "Connection to a known botnet server",
           "threatfox": "Connection to a known malware server (ThreatFox)",
           "urlhaus": "Connection to a site spreading malware (URLhaus)",
           "drop": "Connection to a criminal-run network (Spamhaus DROP)"}


def match_alerts(rows, matcher, names=None):
    """Alerts for live connections to listed addresses, or to addresses looked up as listed domains: {key: alert}.
    rows: the connection rows. names: a dnscache.DnsNames, so domains can match and details can name the site."""
    alerts = {}
    for row in rows:
        if row.get("listening"):
            continue
        protocol, _local, _lport, address, port, _pid = row["key"]
        if not address:
            continue
        program = row["cells"][0]
        if names is not None:
            for name in names.names_for(address):
                for match in matcher.lookup_domain(name):
                    key = ("threat", match["feed"], name, program)
                    alerts[key] = {"key": key, "severity": "High", "title": "Connection to a known-bad domain",
                                   "program": program, "advice": ADVICE,
                                   "detail": "%s is connected to %s port %s, which this computer looked up as %s. %s "
                                             "lists %s as a %s." % (program, address, port, name, match["source"],
                                                                    match["detail"].get("value", name), match["label"])}
        for match in matcher.lookup(address):
            key = ("threat", match["feed"], address, program)
            if match["kind"] in ("threatfox", "urlhaus"):
                alerts[key] = {"key": key, "severity": "High", "title": _TITLES[match["kind"]], "program": program,
                               "advice": ADVICE,
                               "detail": "%s is connected to %s port %s, listed by %s as a %s%s." % (
                                   program, _shown(address, names), port, match["source"], match["label"],
                                   (" (first seen %s)" % match["detail"]["first_seen"][:10])
                                   if match["detail"].get("first_seen") else "")}
                continue
            if match["kind"] == "feodo":
                entry = match["detail"]
                title = "Connection to a known botnet server"
                detail = ("%s is connected to %s port %s, listed by %s as a %s (first seen %s, last online %s)."
                          % (program, _shown(address, names), port, match["source"], match["label"],
                             entry.get("first_seen") or "?", entry.get("last_online") or "?"))
            else:
                title = "Connection to a criminal-run network (Spamhaus DROP)"
                detail = "%s is connected to %s port %s, inside %s." % (program, _shown(address, names), port,
                                                                        match["label"])
            alerts[key] = {"key": key, "severity": "High", "title": title, "program": program,
                           "detail": detail, "advice": ADVICE}
    return alerts


PAST_ADVICE = ("This is from saved History, so it may have happened before the address was listed. Check whether the "
               "program is one you know (Investigate shows where it runs from and its other connections), and whether "
               "it still talks to the address. If you do not recognise it, run a full antivirus scan.")
RECENT_DAYS = 7   # a past connection within this many days is High; older ones are Medium


def history_findings(contacts, matcher, names=None, now=None):
    """Past connections (from HistoryDB.contacts_since) to addresses that are listed now: [alert]."""
    from datetime import datetime, timedelta
    from .history import from_text
    now = now or datetime.now()
    recent = now - timedelta(days=RECENT_DAYS)
    findings = {}
    for contact in contacts:
        for match in matcher.lookup(contact["address"]):
            key = ("pastthreat", match["feed"], contact["address"], contact["program"])
            if key in findings:
                continue
            first, last = from_text(contact["first_seen"]), from_text(contact["last_seen"])
            findings[key] = {
                "key": key,
                "severity": "High" if last >= recent else "Medium",
                "title": "Past connection to a listed address",
                "program": contact["program"],
                "detail": "%s connected to %s port %s between %s and %s (saved History). %s now lists it as a %s." % (
                    contact["program"], _shown(contact["address"], names), contact["port"],
                    first.strftime("%d %b %Y %H:%M"), last.strftime("%d %b %Y %H:%M"),
                    match["source"], match["label"]),
                "advice": PAST_ADVICE,
            }
    return list(findings.values())


LOOKUP_ADVICE = ("Something on this computer looked up a name that a threat feed lists. Windows' DNS cache does not say "
                 "which program asked, so check the Connections page (or the Live column here) for anything talking to "
                 "the addresses it pointed to, and run a full antivirus scan if you cannot explain it. Links in emails "
                 "and adverts can cause a lookup without anything being downloaded.")


def dns_findings(names, matcher, now=None):
    """Lookups (from Windows' DNS cache) of listed domains: [alert]. One per feed and name."""
    found = {}
    for name, addresses in names.by_name.items():
        for match in matcher.lookup_domain(name):
            key = ("badlookup", match["feed"], name)
            if key in found:
                continue
            seen = max(addresses.values())
            found[key] = {
                "key": key, "severity": "Medium", "title": "Lookup of a known-bad domain", "program": "",
                "detail": "This computer looked up %s (answer: %s) at %s. %s lists %s as a %s." % (
                    name, ", ".join(sorted(addresses)[:4]), time.strftime("%d %b %H:%M", time.localtime(seen)),
                    match["source"], match["detail"].get("value", name), match["label"]),
                "advice": LOOKUP_ADVICE,
            }
    return list(found.values())


def credits(store):
    """The credit lines shown with the feeds (Spamhaus requires credit and its date and copyright to be kept)."""
    lines = []
    for key, feed in FEEDS.items():
        meta = store.state.get(key, {}).get("meta") or {}
        line = feed["credit"]
        if meta.get("copyright"):
            stamp = meta.get("timestamp")
            line += " %s%s." % (meta["copyright"], ", list dated %s" % time.strftime("%d %b %Y %H:%M UTC",
                                                                                    time.gmtime(stamp))
                                if isinstance(stamp, (int, float)) else "")
        lines.append(line)
    return lines
