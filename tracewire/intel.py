"""Intel lookup: check indicators (IP addresses, domains, URLs, file hashes, CVE numbers) against everything Tracewire
knows, and give one-click links to look them up elsewhere. No Qt code in here.

What it checks, all on this computer:
- the threat feeds Tracewire downloads (Feodo Tracker, Spamhaus DROP, ThreatFox, URLhaus)
- whether this computer is talking to it right now (the live connection list)
- whether it ever has (saved History), and which programs
- the DNS cache: which names an address was looked up as, and which addresses a name gave
- Threat Center detections, and files examined in cases (for hashes)
- the country and owner, if Locations already saved them (no new lookups are sent)

Nothing is sent anywhere by a lookup. The links open other sites in your browser only when you click them, and
"Reverse DNS" (a query to your DNS server that the address's owner may see) only runs when you press it.

Pasted text is "refanged" first, so indicators written safely in reports (hxxp://, 1.2.3[.]4, evil[.]com) are found.
"""

import ipaddress
import re
import sqlite3
import threading
import urllib.parse
from datetime import datetime

from .settings import data_folder

IP, DOMAIN, URL, MD5, SHA1, SHA256, CVE = "IP address", "Domain", "URL", "MD5", "SHA-1", "SHA-256", "CVE"
HASH_TYPES = (MD5, SHA1, SHA256)
MAX_INDICATORS = 200          # from one paste
MALICIOUS, SEEN, CLEAN, INFO = "Malicious", "Seen here", "Not found", "Info"
EXPLOITED = "Exploited"       # a CVE on CISA's list of actively exploited flaws

# File extensions that look like domains in pasted text (evil.exe, report.pdf) but are not
_NOT_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi", "msp", "lnk",
    "scr", "cpl", "ocx", "txt", "log", "ini", "cfg", "conf", "json", "xml", "yml", "yaml", "csv", "tsv", "html", "htm",
    "php", "asp", "aspx", "jsp", "css", "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "zip", "rar", "7z",
    "gz", "tgz", "tar", "iso", "img", "vhd", "vhdx", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
    "pptm", "pdf", "rtf", "odt", "tmp", "dat", "bin", "db", "sqlite", "bak", "old", "dmp", "pf", "evtx", "reg", "jar",
    "class", "pyc", "so", "dylib", "elf", "apk", "dmg", "pkg", "deb", "rpm", "eml", "msg", "pst", "ost", "mp3", "mp4",
    "avi", "mkv", "wav",
}
_REFANG = (
    (re.compile(r"h[xX]{2}p(s?)(\[?:\]?)//", re.I), r"http\1://"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*@\s*\]|\(\s*at\s*\)|\[\s*at\s*\]", re.I), "@"),
    (re.compile(r"\\\."), "."),
)
_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]}]+", re.I)
_IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_DOMAIN_RE = re.compile(r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})(?![\w-])", re.I)
_HASH_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)


# ---------------------------------------------------------------------------------------------
# Finding indicators in text

def refang(text):
    """'hxxp://evil[.]com' -> 'http://evil.com'."""
    text = str(text or "")
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(indicator):
    """A safe-to-share form: 1.2.3[.]4, evil[.]com, hxxps://... Hashes and CVEs are unchanged."""
    kind, value = indicator["type"], indicator["value"]
    if kind == IP:
        return value.replace(".", "[.]") if ":" not in value else value.replace(":", "[:]")
    if kind == DOMAIN:
        head, _dot, tld = value.rpartition(".")
        return "%s[.]%s" % (head, tld) if head else value
    if kind == URL:
        scheme, rest = value.split("://", 1) if "://" in value else ("", value)
        host, slash, path = rest.partition("/")
        head, _dot, tld = host.rpartition(".")
        host = "%s[.]%s" % (head, tld) if head else host
        return "%s://%s%s%s" % (scheme.replace("http", "hxxp").replace("ftp", "fxp"), host, slash, path) if scheme \
            else host + slash + path
    return value


def _valid_ip(text):
    try:
        return str(ipaddress.ip_address(text.split("%")[0]))
    except ValueError:
        return ""


def _good_domain(name):
    name = name.lower().strip(".")
    if len(name) > 253 or "." not in name:
        return ""
    tld = name.rsplit(".", 1)[1]
    if tld in _NOT_TLDS or tld.isdigit():
        return ""
    return name


def host_of(url):
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def classify(text):
    """One typed indicator -> {"type", "value"} or None."""
    text = refang(text).strip().strip("<>\"'`,;")
    if not text:
        return None
    if _URL_RE.fullmatch(text):
        return {"type": URL, "value": text}
    ip = _valid_ip(text)
    if ip:
        return {"type": IP, "value": ip}
    match = _CVE_RE.fullmatch(text)
    if match:
        return {"type": CVE, "value": "CVE-%s-%s" % match.groups()}
    if _HASH_RE.fullmatch(text):
        return {"type": {32: MD5, 40: SHA1, 64: SHA256}[len(text)], "value": text.lower()}
    if _DOMAIN_RE.fullmatch(text) and _good_domain(text):
        return {"type": DOMAIN, "value": _good_domain(text)}
    return None


def extract(text, limit=MAX_INDICATORS):
    """Every indicator in pasted text (a report, an email, a log), in the order found, without repeats.
    A URL also gives its host. Returns ([indicator], more) where more is True if the limit was reached."""
    text = refang(text)
    found, seen = [], set()

    def add(kind, value):
        if value and (kind, value) not in seen:
            seen.add((kind, value))
            found.append({"type": kind, "value": value})

    spans = []
    for match in _URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        add(URL, url)
        host = host_of(url)
        if _valid_ip(host):
            add(IP, _valid_ip(host))
        elif _good_domain(host):
            add(DOMAIN, _good_domain(host))
        spans.append(match.span())
    rest = list(text)
    for start, end in spans:                 # URLs are done: blank them so their parts are not found twice
        rest[start:end] = " " * (end - start)
    rest = "".join(rest)
    for match in _CVE_RE.finditer(rest):
        add(CVE, "CVE-%s-%s" % match.groups())
    for match in _HASH_RE.finditer(rest):
        value = match.group(1)
        add({32: MD5, 40: SHA1, 64: SHA256}[len(value)], value.lower())
    for match in _IPV4_RE.finditer(rest):
        add(IP, _valid_ip(match.group(0)))
    for match in _IPV6_RE.finditer(rest):
        candidate = match.group(0)
        if candidate.count(":") >= 2 and any(c.isdigit() or c.lower() in "abcdef" for c in candidate.replace(":", "")):
            ip = _valid_ip(candidate)
            if ip and ":" in ip:
                add(IP, ip)
    for match in _DOMAIN_RE.finditer(rest):
        add(DOMAIN, _good_domain(match.group(1)))
    more = len(found) > limit
    return found[:limit], more


# ---------------------------------------------------------------------------------------------
# What kind of address, and where to look it up

def ip_kind(address):
    """A plain description of a non-public address, or '' for a public internet address."""
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return ""
    if ip.is_loopback:
        return "This computer (loopback)"
    if ip.is_link_local:
        return "Link-local: only on this network segment"
    if ip.is_multicast:
        return "Multicast: a group address, not a single device"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "Carrier-grade NAT: your internet provider's shared space, not the internet"
    if ip.is_private:
        for network, text in (("192.0.2.0/24", "documentation"), ("198.51.100.0/24", "documentation"),
                              ("203.0.113.0/24", "documentation"), ("2001:db8::/32", "documentation")):
            if ip in ipaddress.ip_network(network):
                return "Reserved for %s examples: never a real device" % text
        return "Private: a device on a local network, not on the internet"
    if ip.is_reserved or ip.is_unspecified:
        return "Reserved: not used on the internet"
    return ""


def links(indicator):
    """[(site, url)] to look an indicator up in a browser."""
    kind, value = indicator["type"], indicator["value"]
    q = urllib.parse.quote(value, safe="")
    if kind == IP:
        return [("VirusTotal", "https://www.virustotal.com/gui/ip-address/%s" % q),
                ("AbuseIPDB", "https://www.abuseipdb.com/check/%s" % q),
                ("GreyNoise", "https://viz.greynoise.io/ip/%s" % q),
                ("Shodan", "https://www.shodan.io/host/%s" % q),
                ("Censys", "https://search.censys.io/hosts/%s" % q),
                ("AlienVault OTX", "https://otx.alienvault.com/indicator/ip/%s" % q),
                ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%%3A%s" % q),
                ("Talos", "https://talosintelligence.com/reputation_center/lookup?search=%s" % q),
                ("IPinfo", "https://ipinfo.io/%s" % q)]
    if kind == DOMAIN:
        return [("VirusTotal", "https://www.virustotal.com/gui/domain/%s" % q),
                ("urlscan.io", "https://urlscan.io/domain/%s" % q),
                ("AlienVault OTX", "https://otx.alienvault.com/indicator/domain/%s" % q),
                ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%%3A%s" % q),
                ("URLhaus", "https://urlhaus.abuse.ch/browse.php?search=%s" % q),
                ("Talos", "https://talosintelligence.com/reputation_center/lookup?search=%s" % q),
                ("crt.sh (certificates)", "https://crt.sh/?q=%s" % q),
                ("Whois (ICANN)", "https://lookup.icann.org/en/lookup?name=%s" % q)]
    if kind == URL:
        host = host_of(value)
        return [("VirusTotal", "https://www.virustotal.com/gui/search/%s" % urllib.parse.quote(q, safe="")),
                ("urlscan.io", "https://urlscan.io/search/#%s" % urllib.parse.quote('page.url:"%s"' % value, safe="")),
                ("URLhaus", "https://urlhaus.abuse.ch/browse.php?search=%s" % q)] + (
            [("VirusTotal (host)", "https://www.virustotal.com/gui/domain/%s" % urllib.parse.quote(host, safe=""))]
            if host else [])
    if kind in HASH_TYPES:
        label = {MD5: "md5", SHA1: "sha1", SHA256: "sha256"}[kind]
        return [("VirusTotal", "https://www.virustotal.com/gui/file/%s" % q),
                ("MalwareBazaar", "https://bazaar.abuse.ch/browse.php?search=%s%%3A%s" % (label, q)),
                ("ThreatFox", "https://threatfox.abuse.ch/browse.php?search=ioc%%3A%s" % q),
                ("Hybrid Analysis", "https://www.hybrid-analysis.com/search?query=%s" % q),
                ("AlienVault OTX", "https://otx.alienvault.com/indicator/file/%s" % q)]
    if kind == CVE:
        return [("NVD", "https://nvd.nist.gov/vuln/detail/%s" % q),
                ("CVE.org", "https://www.cve.org/CVERecord?id=%s" % q),
                ("CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=%s" % q),
                ("FIRST EPSS", "https://api.first.org/data/v1/epss?cve=%s" % q)]
    return []


# ---------------------------------------------------------------------------------------------
# Checking an indicator against what this computer knows

class Context:
    """What a lookup can draw on. Anything can be None (that check is skipped)."""

    def __init__(self, matcher=None, rows=(), history=None, dns=None, detections=None, cases=None, geo=None,
                 vulns=None, applies=None):
        self.matcher = matcher
        self.rows = rows or []
        self.history = history
        self.dns = dns
        self.detections = detections   # DetectionStore
        self.cases = cases             # CaseStore
        self.geo = geo                 # GeoCache: saved answers only
        self.vulns = vulns             # VulnStore: CISA KEV, EPSS and saved NVD details
        self.applies = applies or {}   # which exploited flaws affect this PC (vulns.analyse)


def _addresses_for(domain, dns):
    """Addresses the DNS cache gave for a domain (and its sub-domains)."""
    if dns is None:
        return {}
    found = {}
    for name, addresses in dns.by_name.items():
        if name == domain or name.endswith("." + domain):
            for address in addresses:
                found.setdefault(address, set()).add(name)
    return found


def check(indicator, ctx):
    """{"indicator", "verdict", "summary", "findings": [(level, text)]} for one indicator.
    level: "bad", "warn", "info" or "ok"."""
    kind, value = indicator["type"], indicator["value"]
    findings = []
    feed_hits, seen_here = [], False

    def feed(matches, what=""):
        for match in matches or []:
            feed_hits.append(match)
            findings.append(("bad", "%s lists %s as %s." % (match["source"], what or value, match["label"])))

    # Threat feeds
    matcher = ctx.matcher
    addresses = {}
    if matcher is not None:
        if kind == IP:
            feed(matcher.lookup(value))
        elif kind == DOMAIN:
            feed(matcher.lookup_domain(value))
        elif kind == URL:
            host = host_of(value)
            if _valid_ip(host):
                feed(matcher.lookup(_valid_ip(host)), host)
            elif host:
                feed(matcher.lookup_domain(host), host)
        elif kind in HASH_TYPES:
            feed(matcher.hashes.get(value))

    # Addresses to look for locally
    if kind == IP:
        addresses = {value: set()}
    elif kind == DOMAIN:
        addresses = _addresses_for(value, ctx.dns)
    elif kind == URL:
        host = host_of(value)
        addresses = {_valid_ip(host): set()} if _valid_ip(host) else _addresses_for(host, ctx.dns)

    if kind == IP:
        local = ip_kind(value)
        if local:
            findings.append(("info", local + "."))
        if ctx.geo is not None and not local:
            try:
                saved, info = ctx.geo.get(value)
            except Exception:
                saved, info = False, None
            if saved and info:
                findings.append(("info", "Location: %s. Owner: %s%s." % (
                    ", ".join(part for part in (info.get("city"), info.get("country")) if part) or "unknown",
                    info.get("org") or "unknown", " (AS%s)" % info["asn"] if info.get("asn") else "")))
        if ctx.dns is not None:
            names = ctx.dns.names_for(value)
            if names:
                seen_here = True
                findings.append(("info", "Looked up on this computer as: %s." % ", ".join(names)))
    elif kind in (DOMAIN, URL) and addresses:
        seen_here = True
        shown = sorted(addresses)[:8]
        findings.append(("info", "This computer looked it up recently. Answers: %s%s." % (
            ", ".join(shown), " and %d more" % (len(addresses) - 8) if len(addresses) > 8 else "")))
        if matcher is not None:
            for address in addresses:
                feed(matcher.lookup(address), address)

    # Live connections
    live = {}
    for row in ctx.rows:
        try:
            remote = row["key"][3]
        except (KeyError, IndexError, TypeError):
            continue
        if remote in addresses:
            live.setdefault(row["cells"][0], set()).add(remote)
    if live:
        seen_here = True
        findings.append(("warn" if feed_hits else "info", "Connected right now: %s." % "; ".join(
            "%s to %s" % (program, ", ".join(sorted(found))) for program, found in sorted(live.items()))))

    # History
    if ctx.history is not None and addresses:
        contacts = []
        for address in list(addresses)[:20]:
            try:
                contacts += ctx.history.contacts_with(address)
            except Exception:
                break
        if contacts:
            seen_here = True
            programs = {}
            for contact in contacts:
                entry = programs.setdefault(contact["program"], [contact["first_seen"], contact["last_seen"], 0])
                entry[0] = min(entry[0], contact["first_seen"])
                entry[1] = max(entry[1], contact["last_seen"])
                entry[2] += contact["samples"] or 0
            parts = ["%s (%s to %s)" % (program, _short(first), _short(last))
                     for program, (first, last, _samples) in sorted(programs.items(), key=lambda item: item[1][1],
                                                                    reverse=True)]
            findings.append(("warn" if feed_hits else "info", "In saved History: %s." % "; ".join(parts[:6]) + (
                " And %d more programs." % (len(parts) - 6) if len(parts) > 6 else "")))

    # Detections and cases
    if ctx.detections is not None:
        needles = {value} | set(addresses)
        if kind == URL and host_of(value):
            needles.add(host_of(value))
        hits = []
        for item in list(ctx.detections.items.values()):
            text = item["id"] + " " + (item.get("detail") or "")
            if any(needle and needle in text for needle in needles):
                hits.append(item)
        if hits:
            seen_here = True
            findings.append(("warn", "In Threat Center detections: %s." % "; ".join(
                "%s (%s)" % (item["title"], item["status"].replace("_", " ")) for item in hits[:5])))
    if ctx.cases is not None and kind in HASH_TYPES:
        try:
            files = ctx.cases.evidence_with(value)
        except Exception:
            files = []
        if files:
            seen_here = True
            findings.append(("warn", "A file examined in a case has this hash: %s." % "; ".join(
                "case #%d, %s" % (case_id, path) for case_id, path in files[:5])))

    exploited = None
    if kind == CVE:
        if ctx.vulns is not None:
            exploited = ctx.vulns.kev_entry(value)
            if exploited:
                findings.append(("bad", "Actively exploited: on CISA's Known Exploited Vulnerabilities list since %s "
                                        "(%s %s)%s." % (exploited["added"], exploited["vendor"], exploited["product"],
                                                        ", used in ransomware attacks" if exploited["ransomware"] else "")))
            applied = ctx.applies.get(value)
            level = {"update": "bad", "fixed": "ok", "likely": "info"}
            if applied and applied["windows"]:
                findings.append((level.get(applied.get("state"), "info"),
                                 "Windows on this PC: %s" % applied.get("reason", "affected by this flaw.")))
            elif applied and applied.get("notes"):
                for name, state, text in applied["notes"]:
                    findings.append((level.get(state, "info"), "%s on this PC: %s" % (name, text)))
            elif applied:
                findings.append(("warn", "Affects installed software: %s." % ", ".join(
                    s["name"] for s in applied["software"])))
            scores = ctx.vulns.epss([value])
            if value in scores:
                score, percentile = scores[value]
                findings.append(("info", "EPSS: %.1f%% chance of exploitation in the next 30 days (higher than %d%% "
                                         "of all CVEs)." % (score * 100, int(percentile * 100))))
            nvd = ctx.vulns.nvd(value)
            if nvd and nvd.get("score") is not None:
                findings.append(("info", "CVSS %s score %.1f (%s)." % (nvd["cvss_version"], nvd["score"], nvd["severity"])))
        if not exploited:
            findings.append(("info", "A published vulnerability. The links show its details, whether it is being "
                                     "exploited (CISA KEV) and how likely that is (EPSS)."))

    if exploited:
        verdict = EXPLOITED
        applied = ctx.applies.get(value) or {}
        summary = "Actively exploited (CISA KEV)%s" % (
            ": needs attention on this PC" if applied.get("state") == "update" else
            ": fixed on this PC" if applied.get("state") == "fixed" else
            ": affects software on this PC" if applied else "")
    elif feed_hits:
        verdict = MALICIOUS
        summary = "On a threat feed: %s" % feed_hits[0]["label"]
    elif seen_here:
        verdict = SEEN
        summary = "Not on Tracewire's feeds, but seen on this computer"
    elif kind == CVE or (kind == IP and ip_kind(value)):
        verdict = INFO
        summary = ip_kind(value) if kind == IP else "Vulnerability"
    else:
        verdict = CLEAN
        summary = "Not on Tracewire's feeds, and not seen on this computer"
    if verdict == CLEAN:
        findings.append(("ok", "Not on any of Tracewire's threat feeds and never seen on this computer. That is not a "
                               "clean bill of health: check the links below too."))
    return {"indicator": indicator, "verdict": verdict, "summary": summary, "findings": findings}


def _short(text):
    try:
        return datetime.strptime(str(text).replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S").strftime("%d %b %H:%M")
    except ValueError:
        return str(text or "")


def note_text(result):
    """One line for a case timeline."""
    indicator = result["indicator"]
    return "Intel lookup: %s %s: %s" % (indicator["type"], defang(indicator), result["summary"])


# ---------------------------------------------------------------------------------------------
# Recent lookups, kept with the Threat Center's database

class LookupLog:
    """The last lookups made (indicator, verdict, when), so you can go back to them."""

    KEEP = 300

    def __init__(self, path=None):
        self.path = path or (data_folder() / "threatcenter.db")
        self._lock = threading.Lock()
        self._conn = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("CREATE TABLE IF NOT EXISTS intel_lookups (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                               "ts TEXT, type TEXT, value TEXT, verdict TEXT, summary TEXT)")
            self._conn.commit()
        except (OSError, sqlite3.Error):
            self._conn = None

    def add(self, result, now=None):
        if self._conn is None:
            return
        indicator = result["indicator"]
        stamp = (now or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            try:
                self._conn.execute("DELETE FROM intel_lookups WHERE type = ? AND value = ?",
                                   (indicator["type"], indicator["value"]))
                self._conn.execute("INSERT INTO intel_lookups (ts, type, value, verdict, summary) VALUES (?, ?, ?, ?, ?)",
                                   (stamp, indicator["type"], indicator["value"], result["verdict"], result["summary"]))
                self._conn.execute("DELETE FROM intel_lookups WHERE id NOT IN (SELECT id FROM intel_lookups "
                                   "ORDER BY id DESC LIMIT ?)", (self.KEEP,))
                self._conn.commit()
            except sqlite3.Error:
                pass

    def recent(self, limit=50):
        if self._conn is None:
            return []
        with self._lock:
            try:
                rows = self._conn.execute("SELECT ts, type, value, verdict, summary FROM intel_lookups ORDER BY id DESC "
                                          "LIMIT ?", (limit,)).fetchall()
            except sqlite3.Error:
                return []
        return [{"ts": r[0], "type": r[1], "value": r[2], "verdict": r[3], "summary": r[4]} for r in rows]

    def clear(self):
        if self._conn is None:
            return
        with self._lock:
            try:
                self._conn.execute("DELETE FROM intel_lookups")
                self._conn.commit()
            except sqlite3.Error:
                pass


def reverse_dns(address, resolver=None):
    """Names for an address from a PTR query (only when asked: the query goes to your DNS server, and the address's
    owner may see it). Returns [names] or a one-item ["(error text)"]."""
    import socket
    resolver = resolver or socket.gethostbyaddr
    try:
        name, aliases, _addresses = resolver(address)
        return [name] + [alias for alias in aliases if alias != name]
    except (socket.herror, socket.gaierror):
        return []
    except OSError as problem:
        return ["(lookup failed: %s)" % problem]
