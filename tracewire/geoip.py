"""Looks up the country, city and owning organisation of internet addresses. No Qt code in here.

Privacy: a lookup sends the remote address (never anything else) to the free ipwho.is service. That is why
Tracewire keeps this switched off until you turn it on. Answers are saved on this computer for 30 days, so
each address is looked up only once in that time. Only public internet addresses are ever sent.

The free service allows 1,000 lookups a day. Tracewire stops at 900, goes slowly (about 2 a second), and
backs off when the service says it is busy or cannot be reached."""

import http.client
import ipaddress
import json
import os
import queue
import sqlite3
import threading
import time
import urllib.parse
from datetime import date
from pathlib import Path

from . import APP_NAME, __version__
from .settings import data_folder

BASE_URL = "https://ipwho.is"
MIN_INTERVAL = 0.5        # seconds between lookups
DAILY_BUDGET = 900        # lookups per day (the service allows 1,000)
TIMEOUT = 6
OK_TTL = 30 * 86400       # how long an answer is kept
NONE_TTL = 86400          # how long "no information" is kept
MEMORY_TTL = 300
MAX_PAUSE = 86400

_HEADERS = {"User-Agent": "%s/%s" % (APP_NAME, __version__), "Accept": "application/json"}


class GeoUnavailable(Exception):
    """The service could not answer right now. retry_after is seconds to wait, if the service said."""

    def __init__(self, message, retry_after=None):
        super().__init__(message)
        self.retry_after = retry_after


def is_public(address):
    """True for an address on the public internet. Private, local and reserved addresses are never looked up."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def parse_response(data):
    """Turn the service's JSON into {"country", "code", "city", "org", "asn", "lat", "lon"}, or None if it is not a
    successful answer."""
    if not isinstance(data, dict) or data.get("success") is not True:
        return None
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}

    def text(value):
        return value.strip() if isinstance(value, str) else ""

    def number(value):
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    asn = connection.get("asn")
    return {
        "country": text(data.get("country")),
        "code": text(data.get("country_code")),
        "city": text(data.get("city")),
        "org": text(connection.get("org")) or text(connection.get("isp")),
        "asn": asn if isinstance(asn, int) and not isinstance(asn, bool) else None,
        "lat": number(data.get("latitude")),
        "lon": number(data.get("longitude")),
    }


def fetch(address, base_url=BASE_URL, timeout=TIMEOUT):
    """Ask the service about one address. Returns the info dict, or None if the service has nothing for it
    (the address is invalid or reserved). Raises GeoUnavailable if it could not answer."""
    parts = urllib.parse.urlsplit(base_url)
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    connection = cls(parts.hostname, parts.port, timeout=timeout)
    try:
        connection.request("GET", "/" + urllib.parse.quote(address, safe=":"), headers=_HEADERS)
        response = connection.getresponse()
        body = response.read(65536)
        retry = response.getheader("Retry-After")
    except (OSError, http.client.HTTPException) as error:
        raise GeoUnavailable("could not reach the lookup service (%s)" % (getattr(error, "strerror", None) or error))
    finally:
        connection.close()

    if response.status == 429:
        raise GeoUnavailable("the lookup service said it is busy", int(retry) if retry and retry.isdigit() else 3600)
    if response.status >= 500:
        raise GeoUnavailable("the lookup service had an error (%d)" % response.status)
    try:
        data = json.loads(body)
    except ValueError:
        raise GeoUnavailable("the lookup service sent an unreadable reply")
    info = parse_response(data)
    if info is not None:
        return info
    message = str(data.get("message", "")) if isinstance(data, dict) else ""
    if "rate limit" in message.lower():
        raise GeoUnavailable("the daily lookup limit was reached", 3600)
    if response.status in (400, 404) or message in ("Invalid IP address", "Reserved range"):
        return None
    raise GeoUnavailable(message or "the lookup service answered with an error (%d)" % response.status)


class GeoCache:
    """Saved answers, in a small database file (geo.db). Safe to use from several threads."""

    def __init__(self, path=None):
        self.path = Path(path or data_folder() / "geo.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        try:
            self._db = self._open()
        except sqlite3.DatabaseError:
            # The file is damaged. Keep it to one side and start a fresh one rather than failing.
            os.replace(self.path, self.path.with_name("geo.db.damaged-%d" % int(time.time())))
            self._db = self._open()

    def _open(self):
        db = sqlite3.connect(self.path, check_same_thread=False)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS geo (ip TEXT PRIMARY KEY, found INTEGER NOT NULL, country TEXT, "
                       "code TEXT, city TEXT, org TEXT, asn INTEGER, lat REAL, lon REAL, fetched INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
            db.commit()
        except sqlite3.DatabaseError:
            db.close()
            raise
        return db

    def get(self, address, now=None):
        """Returns (True, info) for a saved answer (info is None for "no information"), or (False, None)."""
        now = now or time.time()
        with self._lock:
            row = self._db.execute(
                "SELECT found, country, code, city, org, asn, lat, lon, fetched FROM geo WHERE ip = ?", (address,)
            ).fetchone()
        if row is None:
            return False, None
        found, country, code, city, org, asn, lat, lon, fetched = row
        if now - fetched > (OK_TTL if found else NONE_TTL):
            return False, None
        if not found:
            return True, None
        return True, {"country": country or "", "code": code or "", "city": city or "", "org": org or "",
                      "asn": asn, "lat": lat, "lon": lon}

    def put(self, address, info, now=None):
        now = int(now or time.time())
        with self._lock, self._db:
            if info is None:
                self._db.execute("INSERT OR REPLACE INTO geo (ip, found, fetched) VALUES (?, 0, ?)", (address, now))
            else:
                self._db.execute(
                    "INSERT OR REPLACE INTO geo (ip, found, country, code, city, org, asn, lat, lon, fetched) "
                    "VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (address, info["country"], info["code"], info["city"], info["org"], info["asn"],
                     info["lat"], info["lon"], now))

    def meta_get(self, key, default=None):
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else default

    def meta_set(self, key, value):
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, str(value)))

    def clear(self):
        """Forget every saved answer. The daily lookup count is kept, so clearing cannot cause extra lookups."""
        with self._lock, self._db:
            self._db.execute("DELETE FROM geo")

    def count(self):
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM geo").fetchone()[0]


class GeoResolver:
    """Looks up addresses on a background thread, so the window never waits on the internet.

    lookup() answers at once from what is saved and queues anything new. It returns (info, state), where state is
    "off", "local", "pending", "paused", "none" (the service has nothing) or "done"."""

    def __init__(self, cache, enabled=False, base_url=BASE_URL, min_interval=MIN_INTERVAL):
        self.cache = cache
        self.enabled = enabled
        self.base_url = base_url
        self.min_interval = min_interval
        self.paused_until = 0.0
        self.paused_reason = ""
        self._failures = 0
        self._memory = {}
        self._queued = set()
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._used, self._used_day = self._load_budget()
        self._thread = threading.Thread(target=self._work, name="geo-lookup", daemon=True)
        self._thread.start()

    # ---- budget: how many lookups were made today ----

    def _load_budget(self):
        day = self.cache.meta_get("budget_day", "")
        used = self.cache.meta_get("budget_used", "0")
        return (int(used) if used.isdigit() else 0), day

    def _roll_day(self):
        today = date.today().isoformat()
        if self._used_day != today:
            self._used, self._used_day = 0, today
            self.cache.meta_set("budget_day", today)
            self.cache.meta_set("budget_used", 0)

    def _spend(self):
        self._roll_day()
        self._used += 1
        self.cache.meta_set("budget_used", self._used)

    def budget_left(self):
        self._roll_day()
        return max(0, DAILY_BUDGET - self._used)

    # ---- public ----

    def set_enabled(self, enabled):
        self.enabled = bool(enabled)

    def forget(self):
        """Drop what is remembered in memory (used together with GeoCache.clear)."""
        with self._lock:
            self._memory.clear()

    def paused(self, now=None):
        """The reason lookups are on hold right now, or an empty string."""
        now = now or time.time()
        if now < self.paused_until:
            return self.paused_reason
        if self.budget_left() <= 0:
            return "the daily limit was reached"
        return ""

    def queued(self):
        with self._lock:
            return len(self._queued)

    def lookup(self, address):
        if not self.enabled:
            return None, "off"
        if not is_public(address):
            return None, "local"
        now = time.time()
        with self._lock:
            remembered = self._memory.get(address)
            if remembered and remembered[1] > now:
                return remembered[0], ("done" if remembered[0] else "none")
            if address in self._queued:
                return None, "pending"
        found, info = self.cache.get(address, now)
        if found:
            with self._lock:
                self._memory[address] = (info, now + MEMORY_TTL)
            return info, ("done" if info else "none")
        if self.paused(now):
            return None, "paused"
        with self._lock:
            self._queued.add(address)
        self._queue.put(address)
        return None, "pending"

    def stop(self):
        self._queue.put(None)

    # ---- the background thread ----

    def _work(self):
        last = 0.0
        while True:
            address = self._queue.get()
            if address is None:
                return
            try:
                if self.enabled and not self.paused():
                    wait = self.min_interval - (time.time() - last)
                    if wait > 0:
                        time.sleep(wait)
                    last = time.time()
                    self._lookup_one(address)
            finally:
                with self._lock:
                    self._queued.discard(address)

    def _lookup_one(self, address):
        try:
            info = fetch(address, self.base_url)
        except GeoUnavailable as error:
            self._failures += 1
            if error.retry_after:
                self._spend()  # the service did answer, so this counts towards the daily limit
                pause = min(error.retry_after, MAX_PAUSE)
                self.paused_reason = "the lookup service is busy"
            else:
                pause = min(600, 30 * 2 ** (self._failures - 1))
                self.paused_reason = str(error)
            self.paused_until = time.time() + pause
            return
        self._failures = 0
        self._spend()
        self.cache.put(address, info)
        with self._lock:
            self._memory[address] = (info, time.time() + MEMORY_TTL)